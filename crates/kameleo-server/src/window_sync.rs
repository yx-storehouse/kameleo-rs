//! Hybrid low-latency anti-bot-safe multi-window mouse/keyboard/navigation synchronizer (v2.3.0).
//!
//! Architecture:
//! - Master capture: dedicated Win32 OS thread with `WH_MOUSE_LL` + `WH_KEYBOARD_LL` low-level hooks
//!   (lock-free `<10 µs` callbacks, `GetForegroundWindow() == master_hwnd` isolation, `LLMHF_INJECTED` /
//!   `LLKHF_INJECTED` loop guard, RAII `HookGuard`, `Ctrl+Alt+Shift+S` stop & `Ctrl+Alt+Shift+P` pause).
//! - Slave dispatch: persistent loopback WebSocket sessions using native Chromium CDP (`Input.*`,
//!   `Page.*`, `Target.*`) and Junglefox Juggler (`Page.dispatch*`, `Page.insertText`, `Browser.*`).
//!   **ZERO injected JS and ZERO `Runtime.enable`** -> genuine `event.isTrusted === true`.
//! - Keystroke confidentiality: keystrokes, `text`, `key`, `code`, and `vkCode` are NEVER logged.
//!
//! Routes (all under `security_guard` `token_always_required = true`, 64 KiB cap, `Cache-Control: no-store`):
//! - `GET   /api/sync/status`
//! - `POST  /api/sync/start`
//! - `POST  /api/sync/stop`
//! - `POST  /api/sync/pause`
//! - `PATCH /api/sync/options` (and alias `POST|PATCH /api/sync/config`)
//! - `POST  /api/sync/dispatch`
//! - `POST  /api/sync/text`
//! - `POST  /api/sync/navigate`
//! - `POST  /api/sync/tab`

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, FromRef, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message as TungMsg;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use uuid::Uuid;

use kameleo_core::debug_pipe::BrowserChannel;
use kameleo_core::runtime::{
    is_safe_startup_url, normalize_startup_url, BrowserRuntimeManager, RunningStatusSnapshot,
};
use kameleo_core::store::canonical_profile_id;

use crate::vault::no_store;
use crate::windows_mgr::{self, ContentRect};
use crate::AppState;

pub const SYNC_BODY_LIMIT: usize = 64 * 1024;
const MAX_SLAVES: usize = 64;
const MAX_TEXT_BYTES: usize = 16 * 1024;
const MAX_JITTER_DELAY_MS: u32 = 500;
const MAX_JITTER_PX: u32 = 12;
const MIN_MOVE_THROTTLE_MS: u32 = 16;
const MAX_MOVE_THROTTLE_MS: u32 = 200;
const DEFAULT_MOVE_THROTTLE_MS: u32 = 33;
const DEFAULT_VP_W: f64 = 1280.0;
const DEFAULT_VP_H: f64 = 720.0;
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RPC_TIMEOUT: Duration = Duration::from_secs(5);
const JUGGLER_ENABLE_TIMEOUT: Duration = Duration::from_secs(15);
const DISPATCH_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_CONNECT_WAIT: Duration = Duration::from_millis(2500);
const SLAVE_CMD_CAPACITY: usize = 512;
#[cfg_attr(not(windows), allow(dead_code))]
const HOOK_CHANNEL_CAPACITY: usize = 1024;
#[cfg_attr(not(windows), allow(dead_code))]
const MASTER_RECT_CACHE_TTL: Duration = Duration::from_millis(150);
const WATCHDOG_INTERVAL: Duration = Duration::from_millis(500);

pub const STOP_HOTKEY_LABEL: &str = "Ctrl+Alt+Shift+S";
pub const PAUSE_HOTKEY_LABEL: &str = "Ctrl+Alt+Shift+P";

// Canonical (CDP) modifier bitmask
pub const MOD_ALT: u32 = 1;
pub const MOD_CTRL: u32 = 2;
pub const MOD_META: u32 = 4;
pub const MOD_SHIFT: u32 = 8;

// Lock-free hook enablement bitmask
const MASK_MOUSE_CLICK: u8 = 1 << 0;
const MASK_MOUSE_MOVE: u8 = 1 << 1;
const MASK_MOUSE_WHEEL: u8 = 1 << 2;
const MASK_KEYBOARD: u8 = 1 << 3;

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

fn default_true() -> bool {
    true
}

fn default_move_throttle() -> u32 {
    DEFAULT_MOVE_THROTTLE_MS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncOptions {
    #[serde(default = "default_true")]
    pub mouse_click: bool,
    #[serde(default = "default_true")]
    pub mouse_move: bool,
    #[serde(default = "default_true")]
    pub mouse_wheel: bool,
    #[serde(default = "default_true")]
    pub keyboard: bool,
    #[serde(default)]
    pub navigation: bool,
    #[serde(default)]
    pub jitter_delay_ms: u32,
    #[serde(default)]
    pub jitter_px: u32,
    #[serde(default = "default_move_throttle")]
    pub move_throttle_ms: u32,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            mouse_click: true,
            mouse_move: true,
            mouse_wheel: true,
            keyboard: true,
            navigation: false,
            jitter_delay_ms: 0,
            jitter_px: 0,
            move_throttle_ms: DEFAULT_MOVE_THROTTLE_MS,
        }
    }
}

impl SyncOptions {
    pub fn clamped(self) -> Self {
        Self {
            mouse_click: self.mouse_click,
            mouse_move: self.mouse_move,
            mouse_wheel: self.mouse_wheel,
            keyboard: self.keyboard,
            navigation: self.navigation,
            jitter_delay_ms: self.jitter_delay_ms.min(MAX_JITTER_DELAY_MS),
            jitter_px: self.jitter_px.min(MAX_JITTER_PX),
            move_throttle_ms: self
                .move_throttle_ms
                .clamp(MIN_MOVE_THROTTLE_MS, MAX_MOVE_THROTTLE_MS),
        }
    }

    fn hook_mask(self) -> u8 {
        let mut m = 0u8;
        if self.mouse_click {
            m |= MASK_MOUSE_CLICK;
        }
        if self.mouse_move {
            m |= MASK_MOUSE_MOVE;
        }
        if self.mouse_wheel {
            m |= MASK_MOUSE_WHEEL;
        }
        if self.keyboard {
            m |= MASK_KEYBOARD;
        }
        m
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncOptionsPatch {
    mouse_click: Option<bool>,
    mouse_move: Option<bool>,
    mouse_wheel: Option<bool>,
    keyboard: Option<bool>,
    navigation: Option<bool>,
    jitter_delay_ms: Option<u32>,
    jitter_px: Option<u32>,
    move_throttle_ms: Option<u32>,
}

impl SyncOptionsPatch {
    fn apply_to(self, mut base: SyncOptions) -> SyncOptions {
        if let Some(v) = self.mouse_click {
            base.mouse_click = v;
        }
        if let Some(v) = self.mouse_move {
            base.mouse_move = v;
        }
        if let Some(v) = self.mouse_wheel {
            base.mouse_wheel = v;
        }
        if let Some(v) = self.keyboard {
            base.keyboard = v;
        }
        if let Some(v) = self.navigation {
            base.navigation = v;
        }
        if let Some(v) = self.jitter_delay_ms {
            base.jitter_delay_ms = v;
        }
        if let Some(v) = self.jitter_px {
            base.jitter_px = v;
        }
        if let Some(v) = self.move_throttle_ms {
            base.move_throttle_ms = v;
        }
        base.clamped()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MouseButton {
    None,
    Left,
    Middle,
    Right,
    Back,
    Forward,
}

impl MouseButton {
    pub fn as_cdp_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Left => "left",
            Self::Middle => "middle",
            Self::Right => "right",
            Self::Back => "back",
            Self::Forward => "forward",
        }
    }

    /// Juggler numeric mouse button: `0` (left), `1` (middle), `2` (right).
    /// Returns `None` for `back`/`forward` which Juggler's mouse dispatch skips.
    pub fn as_juggler_num(self) -> Option<u32> {
        match self {
            Self::None | Self::Left => Some(0),
            Self::Middle => Some(1),
            Self::Right => Some(2),
            Self::Back | Self::Forward => None,
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn mask_bit(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Left => 1,
            Self::Right => 2,
            Self::Middle => 4,
            Self::Back => 8,
            Self::Forward => 16,
        }
    }
}

#[derive(Debug, Clone)]
pub enum SyncInputEvent {
    MouseDown {
        rx: f64,
        ry: f64,
        button: MouseButton,
        buttons: u32,
        click_count: u32,
        modifiers: u32,
    },
    MouseUp {
        rx: f64,
        ry: f64,
        button: MouseButton,
        buttons: u32,
        click_count: u32,
        modifiers: u32,
    },
    MouseMove {
        rx: f64,
        ry: f64,
        button: MouseButton,
        buttons: u32,
        modifiers: u32,
    },
    MouseWheel {
        rx: f64,
        ry: f64,
        delta_x: f64,
        delta_y: f64,
        modifiers: u32,
    },
    KeyDown {
        key: String,
        code: String,
        key_code: u32,
        text: Option<String>,
        unmodified_text: Option<String>,
        modifiers: u32,
        repeat: bool,
        location: u32,
        commands: Vec<String>,
    },
    KeyUp {
        key: String,
        code: String,
        key_code: u32,
        modifiers: u32,
        location: u32,
    },
    InsertText {
        text: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmergencyHotkey {
    Stop,
    TogglePause,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SlaveDispatchResult {
    pub profile_id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub y: Option<f64>,
    pub delay_ms: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BroadcastItemResult {
    profile_id: String,
    ok: bool,
    error: Option<String>,
}

#[derive(Debug, Clone)]
enum TabOp {
    New { url: String },
    Close,
    Back,
    Forward,
    Reload { ignore_cache: bool },
    Activate { index: usize },
}

impl TabOp {
    fn as_str(&self) -> &'static str {
        match self {
            Self::New { .. } => "new",
            Self::Close => "close",
            Self::Back => "back",
            Self::Forward => "forward",
            Self::Reload { .. } => "reload",
            Self::Activate { .. } => "activate",
        }
    }
}

// ---------------------------------------------------------------------------
// Pure Helpers (100% Headless Unit-Testable)
// ---------------------------------------------------------------------------

/// Translate canonical CDP modifier bitmask (`Alt=1, Ctrl=2, Meta=4, Shift=8`) to
/// Gecko/Juggler `nsIDOMWindowUtils` modifier bitmask (`Alt=1, Ctrl=2, Shift=4, Meta=8`).
#[inline]
pub fn cdp_to_juggler_modifiers(cdp_mods: u32) -> u32 {
    let alt = cdp_mods & MOD_ALT;
    let ctrl = cdp_mods & MOD_CTRL;
    let meta = if (cdp_mods & MOD_META) != 0 { 8 } else { 0 };
    let shift = if (cdp_mods & MOD_SHIFT) != 0 { 4 } else { 0 };
    alt | ctrl | shift | meta
}

/// Convert a physical screen coordinate to normalized `[0.0, 1.0]` inside `content`.
/// Returns `None` if the point lies outside the web viewport (e.g. tab bar, omnibox, window buttons).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn normalize_screen_point(pt_x: i32, pt_y: i32, content: ContentRect) -> Option<(f64, f64)> {
    if content.width <= 0 || content.height <= 0 {
        return None;
    }
    let right = content.x.saturating_add(content.width);
    let bottom = content.y.saturating_add(content.height);
    if pt_x < content.x || pt_x >= right || pt_y < content.y || pt_y >= bottom {
        return None;
    }
    let rx = ((pt_x - content.x) as f64 / content.width as f64).clamp(0.0, 1.0);
    let ry = ((pt_y - content.y) as f64 / content.height as f64).clamp(0.0, 1.0);
    Some((rx, ry))
}

/// Scale normalized `(rx, ry) ∈ [0, 1]` into slave CSS viewport `(vp_w, vp_h)`,
/// clamped inside `[0.0, vp_w - 1.0] × [0.0, vp_h - 1.0]`.
#[inline]
pub fn scale_normalized_coords(rx: f64, ry: f64, vp_w: f64, vp_h: f64) -> (f64, f64) {
    let w = if vp_w.is_finite() && vp_w >= 1.0 { vp_w } else { DEFAULT_VP_W };
    let h = if vp_h.is_finite() && vp_h >= 1.0 { vp_h } else { DEFAULT_VP_H };
    let max_x = (w - 1.0).max(0.0);
    let max_y = (h - 1.0).max(0.0);
    let x = (rx.clamp(0.0, 1.0) * w).clamp(0.0, max_x);
    let y = (ry.clamp(0.0, 1.0) * h).clamp(0.0, max_y);
    (x, y)
}

/// Per-slave paired mouse jitter state.
///
/// Stores the `(dx, dy)` sampled on `mouseDown(button)` and reuses that EXACT offset
/// across intermediate drag moves and the matching `mouseUp(button)` so jitter never
/// converts a stationary click on a small button into a stray drag-off.
#[derive(Debug, Default)]
pub struct JitterState {
    held: HashMap<MouseButton, (f64, f64)>,
}

impl JitterState {
    pub fn sample_offset<R: Rng + ?Sized>(jitter_px: u32, rng: &mut R) -> (f64, f64) {
        let j = jitter_px.min(MAX_JITTER_PX) as i32;
        if j == 0 {
            return (0.0, 0.0);
        }
        let dx = rng.gen_range(-j..=j) as f64;
        let dy = rng.gen_range(-j..=j) as f64;
        (dx, dy)
    }

    fn clamp_to_vp(x: f64, y: f64, dx: f64, dy: f64, vp_w: f64, vp_h: f64) -> (f64, f64) {
        let max_x = (vp_w - 1.0).max(0.0);
        let max_y = (vp_h - 1.0).max(0.0);
        ((x + dx).clamp(0.0, max_x), (y + dy).clamp(0.0, max_y))
    }

    pub fn on_mouse_down<R: Rng + ?Sized>(
        &mut self,
        button: MouseButton,
        base_x: f64,
        base_y: f64,
        vp_w: f64,
        vp_h: f64,
        jitter_px: u32,
        rng: &mut R,
    ) -> (f64, f64) {
        let off = Self::sample_offset(jitter_px, rng);
        if button != MouseButton::None {
            self.held.insert(button, off);
        }
        Self::clamp_to_vp(base_x, base_y, off.0, off.1, vp_w, vp_h)
    }

    pub fn on_mouse_move<R: Rng + ?Sized>(
        &self,
        buttons: u32,
        base_x: f64,
        base_y: f64,
        vp_w: f64,
        vp_h: f64,
        jitter_px: u32,
        rng: &mut R,
    ) -> (f64, f64) {
        if buttons != 0 {
            for btn in [
                MouseButton::Left,
                MouseButton::Right,
                MouseButton::Middle,
                MouseButton::Back,
                MouseButton::Forward,
            ] {
                if (buttons & btn.mask_bit()) != 0 {
                    if let Some(&(dx, dy)) = self.held.get(&btn) {
                        return Self::clamp_to_vp(base_x, base_y, dx, dy, vp_w, vp_h);
                    }
                }
            }
            if let Some(&(dx, dy)) = self.held.values().next() {
                return Self::clamp_to_vp(base_x, base_y, dx, dy, vp_w, vp_h);
            }
        }
        let off = Self::sample_offset(jitter_px, rng);
        Self::clamp_to_vp(base_x, base_y, off.0, off.1, vp_w, vp_h)
    }

    pub fn on_mouse_up(
        &mut self,
        button: MouseButton,
        base_x: f64,
        base_y: f64,
        vp_w: f64,
        vp_h: f64,
    ) -> (f64, f64) {
        let off = self.held.remove(&button).unwrap_or((0.0, 0.0));
        Self::clamp_to_vp(base_x, base_y, off.0, off.1, vp_w, vp_h)
    }
}

/// Standard double/triple click tracker (`dt <= 500 ms`, `|dx| <= 4`, `|dy| <= 4`, same button).
#[derive(Debug, Default)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct ClickTracker {
    last_button: Option<MouseButton>,
    last_x: i32,
    last_y: i32,
    last_time_ms: u32,
    count: u32,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl ClickTracker {
    pub fn register_down(&mut self, button: MouseButton, x: i32, y: i32, time_ms: u32) -> u32 {
        let same_btn = self.last_button == Some(button);
        let dt = time_ms.wrapping_sub(self.last_time_ms);
        let close = x.abs_diff(self.last_x) <= 4 && y.abs_diff(self.last_y) <= 4;
        if same_btn && dt <= 500 && close {
            self.count = (self.count % 3) + 1;
        } else {
            self.count = 1;
        }
        self.last_button = Some(button);
        self.last_x = x;
        self.last_y = y;
        self.last_time_ms = time_ms;
        self.count
    }

    pub fn current_for(&self, button: MouseButton) -> u32 {
        if self.last_button == Some(button) && self.count >= 1 {
            self.count
        } else {
            1
        }
    }
}

/// Detect emergency hotkeys (`Ctrl+Alt+Shift+S` stop, `Ctrl+Alt+Shift+P` pause/resume).
/// Bare `Esc` is deliberately NOT treated as an emergency stop hotkey.
#[inline]
pub fn classify_emergency_hotkey(
    vk: u32,
    is_down: bool,
    ctrl: bool,
    alt: bool,
    shift: bool,
) -> Option<EmergencyHotkey> {
    if !is_down || !(ctrl && alt && shift) {
        return None;
    }
    match vk {
        0x53 => Some(EmergencyHotkey::Stop),        // VK_S
        0x50 => Some(EmergencyHotkey::TogglePause), // VK_P
        _ => None,
    }
}

/// Map `Ctrl+A/C/V/X/Z/Y` (and `Ctrl+Shift+Z`) to Chromium CDP editing `commands`
/// so standard shortcuts execute cleanly on unfocused slave pages.
pub fn cdp_shortcut_commands(modifiers: u32, key: &str, code: &str) -> Vec<String> {
    let has_ctrl = (modifiers & MOD_CTRL) != 0;
    let has_alt_or_meta = (modifiers & (MOD_ALT | MOD_META)) != 0;
    if !has_ctrl || has_alt_or_meta {
        return Vec::new();
    }
    let has_shift = (modifiers & MOD_SHIFT) != 0;
    let letter = if code.len() == 4 && code.starts_with("Key") {
        code.as_bytes()[3].to_ascii_lowercase()
    } else if key.len() == 1 {
        key.as_bytes()[0].to_ascii_lowercase()
    } else {
        return Vec::new();
    };
    let cmd = match (letter, has_shift) {
        (b'a', false) => Some("selectAll"),
        (b'c', false) => Some("copy"),
        (b'v', false) => Some("paste"),
        (b'x', false) => Some("cut"),
        (b'z', false) => Some("undo"),
        (b'z', true) | (b'y', false) => Some("redo"),
        _ => None,
    };
    cmd.map(|s| vec![s.to_string()]).unwrap_or_default()
}

/// Map a Windows virtual-key code (`VK_*`) + `LLKHF_EXTENDED` flag to W3C `(key, code, location)`.
/// `location`: `0` = Standard, `1` = Left, `2` = Right, `3` = Numpad.
pub fn vk_to_w3c(vk: u32, extended: bool, shift: bool) -> (String, String, u32) {
    match vk {
        0x08 => ("Backspace".into(), "Backspace".into(), 0),
        0x09 => ("Tab".into(), "Tab".into(), 0),
        0x0D => {
            if extended {
                ("Enter".into(), "NumpadEnter".into(), 3)
            } else {
                ("Enter".into(), "Enter".into(), 0)
            }
        }
        0x10 | 0xA0 => ("Shift".into(), "ShiftLeft".into(), 1),
        0xA1 => ("Shift".into(), "ShiftRight".into(), 2),
        0x11 => {
            if extended {
                ("Control".into(), "ControlRight".into(), 2)
            } else {
                ("Control".into(), "ControlLeft".into(), 1)
            }
        }
        0xA2 => ("Control".into(), "ControlLeft".into(), 1),
        0xA3 => ("Control".into(), "ControlRight".into(), 2),
        0x12 => {
            if extended {
                ("Alt".into(), "AltRight".into(), 2)
            } else {
                ("Alt".into(), "AltLeft".into(), 1)
            }
        }
        0xA4 => ("Alt".into(), "AltLeft".into(), 1),
        0xA5 => ("Alt".into(), "AltRight".into(), 2),
        0x13 => ("Pause".into(), "Pause".into(), 0),
        0x14 => ("CapsLock".into(), "CapsLock".into(), 0),
        0x1B => ("Escape".into(), "Escape".into(), 0),
        0x20 => (" ".into(), "Space".into(), 0),
        0x21 => {
            if extended {
                ("PageUp".into(), "PageUp".into(), 0)
            } else {
                ("PageUp".into(), "Numpad9".into(), 3)
            }
        }
        0x22 => {
            if extended {
                ("PageDown".into(), "PageDown".into(), 0)
            } else {
                ("PageDown".into(), "Numpad3".into(), 3)
            }
        }
        0x23 => {
            if extended {
                ("End".into(), "End".into(), 0)
            } else {
                ("End".into(), "Numpad1".into(), 3)
            }
        }
        0x24 => {
            if extended {
                ("Home".into(), "Home".into(), 0)
            } else {
                ("Home".into(), "Numpad7".into(), 3)
            }
        }
        0x25 => {
            if extended {
                ("ArrowLeft".into(), "ArrowLeft".into(), 0)
            } else {
                ("ArrowLeft".into(), "Numpad4".into(), 3)
            }
        }
        0x26 => {
            if extended {
                ("ArrowUp".into(), "ArrowUp".into(), 0)
            } else {
                ("ArrowUp".into(), "Numpad8".into(), 3)
            }
        }
        0x27 => {
            if extended {
                ("ArrowRight".into(), "ArrowRight".into(), 0)
            } else {
                ("ArrowRight".into(), "Numpad6".into(), 3)
            }
        }
        0x28 => {
            if extended {
                ("ArrowDown".into(), "ArrowDown".into(), 0)
            } else {
                ("ArrowDown".into(), "Numpad2".into(), 3)
            }
        }
        0x2C => ("PrintScreen".into(), "PrintScreen".into(), 0),
        0x2D => {
            if extended {
                ("Insert".into(), "Insert".into(), 0)
            } else {
                ("Insert".into(), "Numpad0".into(), 3)
            }
        }
        0x2E => {
            if extended {
                ("Delete".into(), "Delete".into(), 0)
            } else {
                ("Delete".into(), "NumpadDecimal".into(), 3)
            }
        }
        0x30..=0x39 => {
            let d = (vk as u8) as char;
            let k = if shift {
                match d {
                    '0' => ")",
                    '1' => "!",
                    '2' => "@",
                    '3' => "#",
                    '4' => "$",
                    '5' => "%",
                    '6' => "^",
                    '7' => "&",
                    '8' => "*",
                    '9' => "(",
                    _ => "",
                }
                .to_string()
            } else {
                d.to_string()
            };
            (k, format!("Digit{d}"), 0)
        }
        0x41..=0x5A => {
            let upper = (vk as u8) as char;
            let k = if shift {
                upper.to_string()
            } else {
                upper.to_ascii_lowercase().to_string()
            };
            (k, format!("Key{upper}"), 0)
        }
        0x5B => ("Meta".into(), "MetaLeft".into(), 1),
        0x5C => ("Meta".into(), "MetaRight".into(), 2),
        0x5D => ("ContextMenu".into(), "ContextMenu".into(), 0),
        0x60..=0x69 => {
            let d = (vk - 0x60) as u8;
            (format!("{d}"), format!("Numpad{d}"), 3)
        }
        0x6A => ("*".into(), "NumpadMultiply".into(), 3),
        0x6B => ("+".into(), "NumpadAdd".into(), 3),
        0x6D => ("-".into(), "NumpadSubtract".into(), 3),
        0x6E => (".".into(), "NumpadDecimal".into(), 3),
        0x6F => ("/".into(), "NumpadDivide".into(), 3),
        0x70..=0x87 => {
            let n = vk - 0x6F;
            (format!("F{n}"), format!("F{n}"), 0)
        }
        0x90 => ("NumLock".into(), "NumLock".into(), 0),
        0x91 => ("ScrollLock".into(), "ScrollLock".into(), 0),
        0xBA => ((if shift { ":" } else { ";" }).into(), "Semicolon".into(), 0),
        0xBB => ((if shift { "+" } else { "=" }).into(), "Equal".into(), 0),
        0xBC => ((if shift { "<" } else { "," }).into(), "Comma".into(), 0),
        0xBD => ((if shift { "_" } else { "-" }).into(), "Minus".into(), 0),
        0xBE => ((if shift { ">" } else { "." }).into(), "Period".into(), 0),
        0xBF => ((if shift { "?" } else { "/" }).into(), "Slash".into(), 0),
        0xC0 => ((if shift { "~" } else { "`" }).into(), "Backquote".into(), 0),
        0xDB => ((if shift { "{" } else { "[" }).into(), "BracketLeft".into(), 0),
        0xDC => ((if shift { "|" } else { "\\" }).into(), "Backslash".into(), 0),
        0xDD => ((if shift { "}" } else { "]" }).into(), "BracketRight".into(), 0),
        0xDE => ((if shift { "\"" } else { "'" }).into(), "Quote".into(), 0),
        0xE2 => ((if shift { ">" } else { "<" }).into(), "IntlBackslash".into(), 0),
        _ => ("Unidentified".into(), String::new(), 0),
    }
}

/// Latest-wins pending `mouseMove` buffer (testable & used by every slave worker).
#[derive(Debug, Clone)]
pub(crate) struct PendingMove {
    pub rx: f64,
    pub ry: f64,
    pub button: MouseButton,
    pub buttons: u32,
    pub modifiers: u32,
}

#[derive(Default)]
pub(crate) struct MoveCoalescer {
    pending: StdMutex<Option<PendingMove>>,
    notify: Notify,
}

impl MoveCoalescer {
    pub fn push(&self, mv: PendingMove) -> bool {
        let mut guard = self.pending.lock().unwrap();
        let replaced = guard.replace(mv).is_some();
        drop(guard);
        self.notify.notify_one();
        replaced
    }

    pub fn take(&self) -> Option<PendingMove> {
        self.pending.lock().unwrap().take()
    }

    pub fn has_pending(&self) -> bool {
        self.pending.lock().unwrap().is_some()
    }

    pub async fn notified(&self) {
        self.notify.notified().await;
    }
}

// ---------------------------------------------------------------------------
// Persistent CDP & Juggler Protocol Connection (ZERO JS, ZERO Runtime.enable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct TargetEndpoint {
    profile_id: String,
    protocol: String,
    ws_url: String,
    snapshot: Option<RunningStatusSnapshot>,
    headless: bool,
    verify_owner: bool,
}

impl TargetEndpoint {
    fn from_snapshot(snap: RunningStatusSnapshot) -> Self {
        Self {
            profile_id: snap.profile_id.clone(),
            protocol: snap.automation_protocol.clone(),
            ws_url: snap.cdp_ws_url.clone(),
            headless: snap.headless,
            snapshot: Some(snap),
            verify_owner: true,
        }
    }
}

async fn connect_ws(url: &str) -> Result<WsStream> {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(64 * 1024 * 1024);
    cfg.max_frame_size = Some(64 * 1024 * 1024);
    let (ws, _) = tokio::time::timeout(
        WS_CONNECT_TIMEOUT,
        tokio_tungstenite::connect_async_with_config(url, Some(cfg), false),
    )
    .await
    .map_err(|_| anyhow!("WebSocket connect timed out"))??;
    Ok(ws)
}

#[derive(Debug, Clone)]
struct JugglerTarget {
    target_id: String,
    session_id: String,
    main_frame_id: Option<String>,
}

enum ProtocolState {
    Cdp {
        active_target_id: Option<String>,
        active_session_id: Option<String>,
        /// target_id -> session_id
        sessions: HashMap<String, String>,
    },
    Juggler {
        /// Ordered list of attached page targets (preserves tab order).
        targets: Vec<JugglerTarget>,
        active_session_id: Option<String>,
    },
}

struct ProtocolConn {
    ws: BrowserChannel,
    next_id: u64,
    state: ProtocolState,
    viewport_css: (f64, f64),
    track_nav: bool,
    nav_events: Vec<String>,
}

impl ProtocolConn {
    async fn connect(
        endpoint: &TargetEndpoint,
        runtime: &BrowserRuntimeManager,
    ) -> Result<Self> {
        let ws = if let Some(ref snap) = endpoint.snapshot {
            if endpoint.verify_owner {
                runtime.verify_endpoint_owner(snap)?;
            }
            tokio::time::timeout(WS_CONNECT_TIMEOUT, runtime.open_channel(snap))
                .await
                .map_err(|_| anyhow!("Automation channel connect timed out"))??
        } else {
            if endpoint.verify_owner {
                bail!("Missing running snapshot for endpoint owner verification");
            }
            BrowserChannel::Ws(Box::new(connect_ws(&endpoint.ws_url).await?))
        };
        let state = if endpoint.protocol == "juggler" {
            ProtocolState::Juggler {
                targets: Vec::new(),
                active_session_id: None,
            }
        } else {
            ProtocolState::Cdp {
                active_target_id: None,
                active_session_id: None,
                sessions: HashMap::new(),
            }
        };
        let mut conn = Self {
            ws,
            next_id: 1,
            state,
            viewport_css: (DEFAULT_VP_W, DEFAULT_VP_H),
            track_nav: false,
            nav_events: Vec::new(),
        };
        conn.attach_initial(endpoint, runtime).await?;
        Ok(conn)
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn handle_event(&mut self, val: &Value) {
        let Some(method) = val.get("method").and_then(Value::as_str) else {
            return;
        };
        match &mut self.state {
            ProtocolState::Cdp {
                active_target_id,
                active_session_id,
                sessions,
            } => match method {
                "Target.attachedToTarget" => {
                    let is_page = val
                        .pointer("/params/targetInfo/type")
                        .and_then(Value::as_str)
                        .map(|t| t == "page")
                        .unwrap_or(false);
                    if is_page {
                        if let (Some(tid), Some(sid)) = (
                            val.pointer("/params/targetInfo/targetId").and_then(Value::as_str),
                            val.pointer("/params/sessionId").and_then(Value::as_str),
                        ) {
                            sessions.insert(tid.to_string(), sid.to_string());
                            if active_session_id.is_none() {
                                *active_target_id = Some(tid.to_string());
                                *active_session_id = Some(sid.to_string());
                            }
                        }
                    }
                }
                "Target.detachedFromTarget" => {
                    let sid = val.pointer("/params/sessionId").and_then(Value::as_str);
                    let tid = val.pointer("/params/targetId").and_then(Value::as_str);
                    if let Some(t) = tid {
                        sessions.remove(t);
                    }
                    if let Some(s) = sid {
                        sessions.retain(|_, v| v != s);
                        if active_session_id.as_deref() == Some(s) {
                            *active_session_id = None;
                            *active_target_id = None;
                        }
                    }
                }
                "Page.frameNavigated" if self.track_nav => {
                    let is_top = val
                        .pointer("/params/frame/parentId")
                        .map(Value::is_null)
                        .unwrap_or(true);
                    if is_top {
                        if let Some(url) = val.pointer("/params/frame/url").and_then(Value::as_str)
                        {
                            self.nav_events.push(url.to_string());
                        }
                    }
                }
                _ => {}
            },
            ProtocolState::Juggler {
                targets,
                active_session_id,
            } => match method {
                "Browser.attachedToTarget" => {
                    let ttype = val
                        .pointer("/params/targetInfo/type")
                        .and_then(Value::as_str)
                        .unwrap_or("page");
                    if ttype == "page" {
                        if let (Some(tid), Some(sid)) = (
                            val.pointer("/params/targetInfo/targetId").and_then(Value::as_str),
                            val.pointer("/params/sessionId").and_then(Value::as_str),
                        ) {
                            if !targets.iter().any(|t| t.session_id == sid) {
                                targets.push(JugglerTarget {
                                    target_id: tid.to_string(),
                                    session_id: sid.to_string(),
                                    main_frame_id: None,
                                });
                            }
                            if active_session_id.is_none() {
                                *active_session_id = Some(sid.to_string());
                            }
                        }
                    }
                }
                "Browser.detachedFromTarget" => {
                    let sid = val.pointer("/params/sessionId").and_then(Value::as_str);
                    let tid = val.pointer("/params/targetId").and_then(Value::as_str);
                    targets.retain(|t| {
                        sid.map(|s| t.session_id != s).unwrap_or(true)
                            && tid.map(|id| t.target_id != id).unwrap_or(true)
                    });
                    if active_session_id
                        .as_deref()
                        .is_some_and(|a| !targets.iter().any(|t| t.session_id == a))
                    {
                        *active_session_id = targets.last().map(|t| t.session_id.clone());
                    }
                }
                "Page.frameAttached" => {
                    let is_main = val
                        .pointer("/params/parentFrameId")
                        .map(Value::is_null)
                        .unwrap_or(true);
                    if is_main {
                        if let (Some(sid), Some(fid)) = (
                            val.get("sessionId").and_then(Value::as_str),
                            val.pointer("/params/frameId").and_then(Value::as_str),
                        ) {
                            if let Some(t) = targets.iter_mut().find(|t| t.session_id == sid) {
                                if t.main_frame_id.is_none() {
                                    t.main_frame_id = Some(fid.to_string());
                                }
                            }
                        }
                    }
                }
                "Page.navigationCommitted" if self.track_nav => {
                    let sid = val.get("sessionId").and_then(Value::as_str);
                    let fid = val.pointer("/params/frameId").and_then(Value::as_str);
                    let url = val.pointer("/params/url").and_then(Value::as_str);
                    if let (Some(sid), Some(fid), Some(url)) = (sid, fid, url) {
                        let is_main = targets
                            .iter()
                            .find(|t| t.session_id == sid)
                            .and_then(|t| t.main_frame_id.as_deref())
                            .map(|mf| mf == fid)
                            .unwrap_or(false);
                        if is_main {
                            self.nav_events.push(url.to_string());
                        }
                    }
                }
                _ => {}
            },
        }
    }

    async fn rpc_timeout(
        &mut self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value> {
        let id = self.alloc_id();
        let req = if let Some(sid) = session_id {
            json!({ "id": id, "sessionId": sid, "method": method, "params": params })
        } else {
            json!({ "id": id, "method": method, "params": params })
        };
        self.ws.send(TungMsg::Text(req.to_string().into())).await?;

        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                bail!("RPC timed out waiting for {method}");
            }
            let next = tokio::time::timeout(rem, self.ws.next())
                .await
                .map_err(|_| anyhow!("RPC timed out waiting for {method}"))?;
            let Some(msg_res) = next else {
                bail!("WebSocket closed while waiting for {method}");
            };
            let msg = msg_res?;
            match msg {
                TungMsg::Text(txt) => {
                    let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                        continue;
                    };
                    if val.get("id").and_then(Value::as_u64) == Some(id) {
                        if let Some(err) = val.get("error") {
                            let emsg = err
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("protocol RPC error");
                            bail!("{method}: {emsg}");
                        }
                        return Ok(val.get("result").cloned().unwrap_or(Value::Null));
                    }
                    self.handle_event(&val);
                }
                TungMsg::Ping(data) => {
                    let _ = self.ws.send(TungMsg::Pong(data)).await;
                }
                TungMsg::Close(_) => {
                    bail!("WebSocket closed by browser during {method}");
                }
                _ => {}
            }
        }
    }

    async fn rpc(&mut self, session_id: Option<&str>, method: &str, params: Value) -> Result<Value> {
        self.rpc_timeout(session_id, method, params, RPC_TIMEOUT)
            .await
    }

    async fn drain_incoming(&mut self, msg: std::result::Result<TungMsg, tokio_tungstenite::tungstenite::Error>) -> Result<()> {
        match msg? {
            TungMsg::Text(txt) => {
                if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                    self.handle_event(&val);
                }
            }
            TungMsg::Ping(data) => {
                let _ = self.ws.send(TungMsg::Pong(data)).await;
            }
            TungMsg::Close(_) => bail!("WebSocket closed by remote peer"),
            _ => {}
        }
        Ok(())
    }

    async fn attach_initial(
        &mut self,
        endpoint: &TargetEndpoint,
        runtime: &BrowserRuntimeManager,
    ) -> Result<()> {
        match self.state {
            ProtocolState::Cdp { .. } => {
                self.ensure_cdp_active_session().await?;
                self.refresh_viewport(endpoint, runtime).await;
            }
            ProtocolState::Juggler { .. } => {
                self.rpc_timeout(
                    None,
                    "Browser.enable",
                    json!({ "attachToDefaultContext": true }),
                    JUGGLER_ENABLE_TIMEOUT,
                )
                .await?;
                // Wait briefly for existing target + main `Page.frameAttached` events if not already received.
                let wait_dl = Instant::now() + Duration::from_millis(1200);
                while !self.juggler_has_active_frame() && Instant::now() < wait_dl {
                    let rem = wait_dl
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(200));
                    match tokio::time::timeout(rem, self.ws.next()).await {
                        Ok(Some(msg)) => {
                            self.drain_incoming(msg).await?;
                        }
                        Ok(None) => bail!("Juggler WebSocket closed during initial attach"),
                        Err(_) => {
                            if self.juggler_active_session().is_some() {
                                // Some mocks / blank tabs emit attachedToTarget without immediate frameAttached.
                                break;
                            }
                        }
                    }
                }
                self.refresh_viewport(endpoint, runtime).await;
            }
        }
        Ok(())
    }

    fn juggler_active_session(&self) -> Option<String> {
        match &self.state {
            ProtocolState::Juggler {
                active_session_id,
                targets,
            } => active_session_id
                .clone()
                .or_else(|| targets.first().map(|t| t.session_id.clone())),
            _ => None,
        }
    }

    fn juggler_has_active_frame(&self) -> bool {
        match &self.state {
            ProtocolState::Juggler {
                targets,
                active_session_id,
            } => {
                let Some(sid) = active_session_id
                    .as_deref()
                    .or_else(|| targets.first().map(|t| t.session_id.as_str()))
                else {
                    return false;
                };
                targets
                    .iter()
                    .find(|t| t.session_id == sid)
                    .and_then(|t| t.main_frame_id.as_ref())
                    .is_some()
            }
            _ => false,
        }
    }

    fn juggler_active_session_and_frame(&self) -> Option<(String, Option<String>)> {
        match &self.state {
            ProtocolState::Juggler {
                targets,
                active_session_id,
            } => {
                let target = active_session_id
                    .as_deref()
                    .and_then(|sid| targets.iter().find(|t| t.session_id == sid))
                    .or_else(|| targets.first())?;
                Some((target.session_id.clone(), target.main_frame_id.clone()))
            }
            _ => None,
        }
    }

    async fn list_cdp_page_targets(&mut self) -> Result<Vec<String>> {
        let res = self.rpc(None, "Target.getTargets", json!({})).await?;
        let mut pages: Vec<String> = Vec::new();
        let mut fallback: Vec<String> = Vec::new();
        if let Some(arr) = res.get("targetInfos").and_then(Value::as_array) {
            for info in arr {
                if info.get("type").and_then(Value::as_str) != Some("page") {
                    continue;
                }
                let Some(tid) = info.get("targetId").and_then(Value::as_str) else {
                    continue;
                };
                let url = info.get("url").and_then(Value::as_str).unwrap_or("");
                if url.starts_with("devtools://") || url.starts_with("chrome-extension://") {
                    fallback.push(tid.to_string());
                } else {
                    pages.push(tid.to_string());
                }
            }
        }
        if pages.is_empty() {
            pages = fallback;
        }
        Ok(pages)
    }

    async fn attach_cdp_target(&mut self, target_id: &str) -> Result<String> {
        if let ProtocolState::Cdp {
            sessions,
            active_target_id,
            active_session_id,
        } = &mut self.state
        {
            if let Some(existing) = sessions.get(target_id).cloned() {
                *active_target_id = Some(target_id.to_string());
                *active_session_id = Some(existing.clone());
                return Ok(existing);
            }
        }
        let res = self
            .rpc(
                None,
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
            )
            .await?;
        let sid = res
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("Target.attachToTarget missing sessionId"))?
            .to_string();
        if let ProtocolState::Cdp {
            sessions,
            active_target_id,
            active_session_id,
        } = &mut self.state
        {
            sessions.insert(target_id.to_string(), sid.clone());
            *active_target_id = Some(target_id.to_string());
            *active_session_id = Some(sid.clone());
        }
        Ok(sid)
    }

    async fn ensure_cdp_active_session(&mut self) -> Result<String> {
        if let ProtocolState::Cdp {
            active_session_id: Some(ref sid),
            ..
        } = self.state
        {
            return Ok(sid.clone());
        }
        let pages = self.list_cdp_page_targets().await?;
        let Some(first) = pages.first() else {
            bail!("No open page target found");
        };
        self.attach_cdp_target(first).await
    }

    async fn enable_master_nav_events(&mut self) -> Result<()> {
        self.track_nav = true;
        match self.state {
            ProtocolState::Cdp { .. } => {
                let sid = self.ensure_cdp_active_session().await?;
                // Read-only `Page.enable` ONLY (zero `Runtime.enable`, zero injected JS!).
                self.rpc(Some(&sid), "Page.enable", json!({})).await?;
                Ok(())
            }
            ProtocolState::Juggler { .. } => {
                // `Page.navigationCommitted` is already emitted after `Browser.enable`.
                Ok(())
            }
        }
    }

    async fn refresh_viewport(
        &mut self,
        endpoint: &TargetEndpoint,
        runtime: &BrowserRuntimeManager,
    ) {
        match self.state {
            ProtocolState::Cdp { .. } => {
                if let Ok(sid) = self.ensure_cdp_active_session().await {
                    if let Ok(res) = self.rpc(Some(&sid), "Page.getLayoutMetrics", json!({})).await
                    {
                        let vp = res
                            .get("cssLayoutViewport")
                            .or_else(|| res.get("layoutViewport"));
                        if let Some(vp) = vp {
                            let w = vp.get("clientWidth").and_then(Value::as_f64);
                            let h = vp.get("clientHeight").and_then(Value::as_f64);
                            if let (Some(w), Some(h)) = (w, h) {
                                if w.is_finite() && h.is_finite() && w >= 1.0 && h >= 1.0 {
                                    self.viewport_css = (w, h);
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            ProtocolState::Juggler { .. } => {
                if !endpoint.headless && endpoint.verify_owner {
                    let rt = runtime.clone();
                    let pid = endpoint.profile_id.clone();
                    if let Ok(Some((w, h))) = tokio::task::spawn_blocking(move || {
                        let resolved = windows_mgr::find_primary_hwnd(&rt, &pid)?;
                        windows_mgr::estimate_window_css_viewport(resolved.hwnd, "juggler")
                    })
                    .await
                    {
                        if w.is_finite() && h.is_finite() && w >= 1.0 && h >= 1.0 {
                            self.viewport_css = (w, h);
                            return;
                        }
                    }
                }
            }
        }
    }

    async fn dispatch_input(
        &mut self,
        ev: &SyncInputEvent,
        jitter_px: u32,
        jitter_state: &mut JitterState,
    ) -> Result<(Option<f64>, Option<f64>)> {
        let (vp_w, vp_h) = self.viewport_css;
        let is_juggler = matches!(self.state, ProtocolState::Juggler { .. });

        match ev {
            SyncInputEvent::MouseDown {
                rx,
                ry,
                button,
                buttons,
                click_count,
                modifiers,
            } => {
                let (bx, by) = scale_normalized_coords(*rx, *ry, vp_w, vp_h);
                let (x, y) = {
                    let mut rng = rand::thread_rng();
                    jitter_state.on_mouse_down(*button, bx, by, vp_w, vp_h, jitter_px, &mut rng)
                };
                if is_juggler {
                    let Some(jbtn) = button.as_juggler_num() else {
                        return Ok((Some(x), Some(y)));
                    };
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(
                        Some(&sid),
                        "Page.dispatchMouseEvent",
                        json!({
                            "type": "mousedown",
                            "x": x,
                            "y": y,
                            "button": jbtn,
                            "buttons": buttons,
                            "clickCount": (*click_count).max(1),
                            "modifiers": cdp_to_juggler_modifiers(*modifiers),
                        }),
                    )
                    .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    self.rpc(
                        Some(&sid),
                        "Input.dispatchMouseEvent",
                        json!({
                            "type": "mousePressed",
                            "x": x,
                            "y": y,
                            "button": button.as_cdp_str(),
                            "buttons": buttons,
                            "clickCount": (*click_count).max(1),
                            "modifiers": modifiers,
                            "pointerType": "mouse",
                        }),
                    )
                    .await?;
                }
                Ok((Some(x), Some(y)))
            }
            SyncInputEvent::MouseUp {
                rx,
                ry,
                button,
                buttons,
                click_count,
                modifiers,
            } => {
                let (bx, by) = scale_normalized_coords(*rx, *ry, vp_w, vp_h);
                let (x, y) = jitter_state.on_mouse_up(*button, bx, by, vp_w, vp_h);
                if is_juggler {
                    let Some(jbtn) = button.as_juggler_num() else {
                        return Ok((Some(x), Some(y)));
                    };
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(
                        Some(&sid),
                        "Page.dispatchMouseEvent",
                        json!({
                            "type": "mouseup",
                            "x": x,
                            "y": y,
                            "button": jbtn,
                            "buttons": buttons,
                            "clickCount": (*click_count).max(1),
                            "modifiers": cdp_to_juggler_modifiers(*modifiers),
                        }),
                    )
                    .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    self.rpc(
                        Some(&sid),
                        "Input.dispatchMouseEvent",
                        json!({
                            "type": "mouseReleased",
                            "x": x,
                            "y": y,
                            "button": button.as_cdp_str(),
                            "buttons": buttons,
                            "clickCount": (*click_count).max(1),
                            "modifiers": modifiers,
                            "pointerType": "mouse",
                        }),
                    )
                    .await?;
                }
                Ok((Some(x), Some(y)))
            }
            SyncInputEvent::MouseMove {
                rx,
                ry,
                button,
                buttons,
                modifiers,
            } => {
                let (bx, by) = scale_normalized_coords(*rx, *ry, vp_w, vp_h);
                let (x, y) = {
                    let mut rng = rand::thread_rng();
                    jitter_state.on_mouse_move(*buttons, bx, by, vp_w, vp_h, jitter_px, &mut rng)
                };
                if is_juggler {
                    let jbtn = button.as_juggler_num().unwrap_or(0);
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(
                        Some(&sid),
                        "Page.dispatchMouseEvent",
                        json!({
                            "type": "mousemove",
                            "x": x,
                            "y": y,
                            "button": jbtn,
                            "buttons": buttons,
                            "modifiers": cdp_to_juggler_modifiers(*modifiers),
                        }),
                    )
                    .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    self.rpc(
                        Some(&sid),
                        "Input.dispatchMouseEvent",
                        json!({
                            "type": "mouseMoved",
                            "x": x,
                            "y": y,
                            "button": button.as_cdp_str(),
                            "buttons": buttons,
                            "clickCount": 0,
                            "modifiers": modifiers,
                            "pointerType": "mouse",
                        }),
                    )
                    .await?;
                }
                Ok((Some(x), Some(y)))
            }
            SyncInputEvent::MouseWheel {
                rx,
                ry,
                delta_x,
                delta_y,
                modifiers,
            } => {
                let (x, y) = scale_normalized_coords(*rx, *ry, vp_w, vp_h);
                if is_juggler {
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(
                        Some(&sid),
                        "Page.dispatchWheelEvent",
                        json!({
                            "x": x,
                            "y": y,
                            "deltaX": delta_x,
                            "deltaY": delta_y,
                            "deltaZ": 0.0,
                            "modifiers": cdp_to_juggler_modifiers(*modifiers),
                        }),
                    )
                    .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    self.rpc(
                        Some(&sid),
                        "Input.dispatchMouseEvent",
                        json!({
                            "type": "mouseWheel",
                            "x": x,
                            "y": y,
                            "deltaX": delta_x,
                            "deltaY": delta_y,
                            "modifiers": modifiers,
                        }),
                    )
                    .await?;
                }
                Ok((Some(x), Some(y)))
            }
            SyncInputEvent::KeyDown {
                key,
                code,
                key_code,
                text,
                unmodified_text,
                modifiers,
                repeat,
                location,
                commands,
            } => {
                let non_empty_text = text.as_deref().filter(|t| !t.is_empty());
                if is_juggler {
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    let mut params = json!({
                        "type": "keydown",
                        "key": key,
                        "keyCode": key_code,
                        "code": code,
                        "location": location,
                        "repeat": repeat,
                    });
                    if let Some(t) = non_empty_text {
                        params["text"] = json!(t);
                    }
                    self.rpc(Some(&sid), "Page.dispatchKeyEvent", params)
                        .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    let has_ctrl_alt_meta = (*modifiers & (MOD_CTRL | MOD_ALT | MOD_META)) != 0;
                    let ev_type = if non_empty_text.is_some() && !has_ctrl_alt_meta {
                        "keyDown"
                    } else {
                        "rawKeyDown"
                    };
                    let mut params = json!({
                        "type": ev_type,
                        "key": key,
                        "code": code,
                        "windowsVirtualKeyCode": key_code,
                        "nativeVirtualKeyCode": key_code,
                        "modifiers": modifiers,
                        "autoRepeat": repeat,
                        "location": location,
                    });
                    if let Some(t) = non_empty_text {
                        if !has_ctrl_alt_meta {
                            params["text"] = json!(t);
                            let unmod = unmodified_text
                                .as_deref()
                                .filter(|u| !u.is_empty())
                                .unwrap_or(t);
                            params["unmodifiedText"] = json!(unmod);
                        }
                    }
                    let eff_cmds = if !commands.is_empty() {
                        commands.clone()
                    } else {
                        cdp_shortcut_commands(*modifiers, key, code)
                    };
                    if !eff_cmds.is_empty() {
                        params["commands"] = json!(eff_cmds);
                    }
                    self.rpc(Some(&sid), "Input.dispatchKeyEvent", params)
                        .await?;
                }
                Ok((None, None))
            }
            SyncInputEvent::KeyUp {
                key,
                code,
                key_code,
                modifiers,
                location,
            } => {
                if is_juggler {
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(
                        Some(&sid),
                        "Page.dispatchKeyEvent",
                        json!({
                            "type": "keyup",
                            "key": key,
                            "keyCode": key_code,
                            "code": code,
                            "location": location,
                            "repeat": false,
                        }),
                    )
                    .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    self.rpc(
                        Some(&sid),
                        "Input.dispatchKeyEvent",
                        json!({
                            "type": "keyUp",
                            "key": key,
                            "code": code,
                            "windowsVirtualKeyCode": key_code,
                            "nativeVirtualKeyCode": key_code,
                            "modifiers": modifiers,
                            "autoRepeat": false,
                            "location": location,
                        }),
                    )
                    .await?;
                }
                Ok((None, None))
            }
            SyncInputEvent::InsertText { text } => {
                if is_juggler {
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(Some(&sid), "Page.insertText", json!({ "text": text }))
                        .await?;
                } else {
                    let sid = self.ensure_cdp_active_session().await?;
                    self.rpc(Some(&sid), "Input.insertText", json!({ "text": text }))
                        .await?;
                }
                Ok((None, None))
            }
        }
    }

    /// Run a session-scoped Chromium CDP `Page.*` command, briefly re-attaching & retrying
    /// if Chromium reports a transient cross-document commit error (`Not attached to an active page`
    /// / `Session with given id not found`).
    async fn cdp_page_rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        for attempt in 0..6u64 {
            let sid = self.ensure_cdp_active_session().await?;
            match self.rpc(Some(&sid), method, params.clone()).await {
                Ok(v) => return Ok(v),
                Err(e) if attempt < 5 => {
                    let msg = e.to_string();
                    let transient = msg.contains("Not attached to an active page")
                        || msg.contains("Session with given id not found")
                        || msg.contains("No target with given id found");
                    if !transient {
                        return Err(e);
                    }
                    if let ProtocolState::Cdp {
                        active_target_id,
                        active_session_id,
                        sessions,
                    } = &mut self.state
                    {
                        if let Some(tid) = active_target_id.take() {
                            sessions.remove(&tid);
                        }
                        *active_session_id = None;
                    }
                    tokio::time::sleep(Duration::from_millis(80 * (attempt + 1))).await;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    async fn navigate(&mut self, url: &str) -> Result<()> {
        if !is_safe_startup_url(url) {
            bail!("Blocked unsafe navigation URL");
        }
        match self.state {
            ProtocolState::Cdp { .. } => {
                self.cdp_page_rpc("Page.navigate", json!({ "url": url }))
                    .await?;
                Ok(())
            }
            ProtocolState::Juggler { .. } => {
                let (sid, fid_opt) = self
                    .juggler_active_session_and_frame()
                    .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                let fid = fid_opt.ok_or_else(|| anyhow!("Juggler main frameId not attached yet"))?;
                self.rpc(
                    Some(&sid),
                    "Page.navigate",
                    json!({ "frameId": fid, "url": url }),
                )
                .await?;
                Ok(())
            }
        }
    }

    async fn tab_op(
        &mut self,
        op: &TabOp,
        endpoint: &TargetEndpoint,
        runtime: &BrowserRuntimeManager,
    ) -> Result<()> {
        match self.state {
            ProtocolState::Cdp { .. } => match op {
                TabOp::New { url } => {
                    if !is_safe_startup_url(url) {
                        bail!("Blocked unsafe tab URL");
                    }
                    let res = self
                        .rpc(None, "Target.createTarget", json!({ "url": url }))
                        .await?;
                    if let Some(tid) = res.get("targetId").and_then(Value::as_str) {
                        let _ = self.attach_cdp_target(tid).await;
                        self.refresh_viewport(endpoint, runtime).await;
                    }
                    Ok(())
                }
                TabOp::Close => {
                    let tid = match &self.state {
                        ProtocolState::Cdp {
                            active_target_id: Some(t),
                            ..
                        } => t.clone(),
                        _ => {
                            let pages = self.list_cdp_page_targets().await?;
                            pages
                                .into_iter()
                                .next()
                                .ok_or_else(|| anyhow!("No page target to close"))?
                        }
                    };
                    self.rpc(None, "Target.closeTarget", json!({ "targetId": tid }))
                        .await?;
                    if let ProtocolState::Cdp {
                        active_target_id,
                        active_session_id,
                        sessions,
                    } = &mut self.state
                    {
                        sessions.remove(&tid);
                        if active_target_id.as_deref() == Some(tid.as_str()) {
                            *active_target_id = None;
                            *active_session_id = None;
                        }
                    }
                    let _ = self.ensure_cdp_active_session().await;
                    Ok(())
                }
                TabOp::Back | TabOp::Forward => {
                    let hist = self
                        .cdp_page_rpc("Page.getNavigationHistory", json!({}))
                        .await?;
                    let cur = hist
                        .get("currentIndex")
                        .and_then(Value::as_i64)
                        .ok_or_else(|| anyhow!("Missing currentIndex in navigation history"))?;
                    let entries = hist
                        .get("entries")
                        .and_then(Value::as_array)
                        .ok_or_else(|| anyhow!("Missing entries in navigation history"))?;
                    let next_idx = if matches!(op, TabOp::Back) {
                        cur - 1
                    } else {
                        cur + 1
                    };
                    if next_idx < 0 || (next_idx as usize) >= entries.len() {
                        return Ok(());
                    }
                    if let Some(entry_id) = entries[next_idx as usize].get("id").and_then(Value::as_i64) {
                        self.cdp_page_rpc(
                            "Page.navigateToHistoryEntry",
                            json!({ "entryId": entry_id }),
                        )
                        .await?;
                    }
                    Ok(())
                }
                TabOp::Reload { ignore_cache } => {
                    self.cdp_page_rpc("Page.reload", json!({ "ignoreCache": ignore_cache }))
                        .await?;
                    Ok(())
                }
                TabOp::Activate { index } => {
                    let pages = self.list_cdp_page_targets().await?;
                    let Some(tid) = pages.get(*index).cloned() else {
                        bail!("Tab index {index} out of range (open tabs: {})", pages.len());
                    };
                    self.rpc(None, "Target.activateTarget", json!({ "targetId": tid }))
                        .await?;
                    let _ = self.attach_cdp_target(&tid).await;
                    self.refresh_viewport(endpoint, runtime).await;
                    Ok(())
                }
            },
            ProtocolState::Juggler { .. } => match op {
                TabOp::New { url } => {
                    if !is_safe_startup_url(url) {
                        bail!("Blocked unsafe tab URL");
                    }
                    let res = self.rpc(None, "Browser.newPage", json!({})).await?;
                    let new_tid = res
                        .get("targetId")
                        .and_then(Value::as_str)
                        .ok_or_else(|| anyhow!("Browser.newPage missing targetId"))?
                        .to_string();
                    let wait_dl = Instant::now() + Duration::from_secs(6);
                    let mut ready_pair: Option<(String, String)> = None;
                    while Instant::now() < wait_dl {
                        if let ProtocolState::Juggler { targets, .. } = &self.state {
                            if let Some(t) = targets.iter().find(|t| t.target_id == new_tid) {
                                if let Some(ref fid) = t.main_frame_id {
                                    ready_pair = Some((t.session_id.clone(), fid.clone()));
                                    break;
                                }
                            }
                        }
                        let rem = wait_dl.saturating_duration_since(Instant::now());
                        match tokio::time::timeout(rem, self.ws.next()).await {
                            Ok(Some(msg)) => self.drain_incoming(msg).await?,
                            Ok(None) => bail!("Juggler WebSocket closed waiting for new tab"),
                            Err(_) => break,
                        }
                    }
                    if let ProtocolState::Juggler {
                        targets,
                        active_session_id,
                    } = &mut self.state
                    {
                        if let Some(t) = targets.iter().find(|t| t.target_id == new_tid) {
                            *active_session_id = Some(t.session_id.clone());
                        }
                    }
                    if !url.eq_ignore_ascii_case("about:blank") {
                        if let Some((sid, fid)) = ready_pair {
                            self.rpc(
                                Some(&sid),
                                "Page.navigate",
                                json!({ "frameId": fid, "url": url }),
                            )
                            .await?;
                        }
                    }
                    Ok(())
                }
                TabOp::Close => {
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(
                        Some(&sid),
                        "Page.close",
                        json!({ "runBeforeUnload": false }),
                    )
                    .await?;
                    if let ProtocolState::Juggler {
                        targets,
                        active_session_id,
                    } = &mut self.state
                    {
                        targets.retain(|t| t.session_id != sid);
                        *active_session_id = targets.last().map(|t| t.session_id.clone());
                    }
                    Ok(())
                }
                TabOp::Back => {
                    let (sid, fid_opt) = self
                        .juggler_active_session_and_frame()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    let fid = fid_opt.ok_or_else(|| anyhow!("Juggler main frameId unavailable"))?;
                    self.rpc(Some(&sid), "Page.goBack", json!({ "frameId": fid }))
                        .await?;
                    Ok(())
                }
                TabOp::Forward => {
                    let (sid, fid_opt) = self
                        .juggler_active_session_and_frame()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    let fid = fid_opt.ok_or_else(|| anyhow!("Juggler main frameId unavailable"))?;
                    self.rpc(Some(&sid), "Page.goForward", json!({ "frameId": fid }))
                        .await?;
                    Ok(())
                }
                TabOp::Reload { .. } => {
                    let sid = self
                        .juggler_active_session()
                        .ok_or_else(|| anyhow!("No attached Juggler page session"))?;
                    self.rpc(Some(&sid), "Page.reload", json!({})).await?;
                    Ok(())
                }
                TabOp::Activate { index } => {
                    let sid = match &self.state {
                        ProtocolState::Juggler { targets, .. } => targets
                            .get(*index)
                            .map(|t| t.session_id.clone())
                            .ok_or_else(|| {
                                anyhow!(
                                    "Tab index {index} out of range (open tabs: {})",
                                    targets.len()
                                )
                            })?,
                        _ => unreachable!(),
                    };
                    self.rpc(Some(&sid), "Page.bringToFront", json!({})).await?;
                    if let ProtocolState::Juggler {
                        active_session_id, ..
                    } = &mut self.state
                    {
                        *active_session_id = Some(sid);
                    }
                    Ok(())
                }
            },
        }
    }

    async fn close(mut self) {
        let _ = self.ws.close(None).await;
    }
}

// ---------------------------------------------------------------------------
// Per-Slave Ordered FIFO Worker with Coalescing & Jitter
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SlaveViewportJson {
    width: f64,
    height: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SlaveStatusJson {
    profile_id: String,
    protocol: String,
    state: String,
    viewport: SlaveViewportJson,
    dispatched: u64,
    errors: u64,
    last_error: Option<String>,
}

struct SlaveSharedStatus {
    state: StdMutex<String>,
    viewport: StdMutex<(f64, f64)>,
    dispatched: AtomicU64,
    errors: AtomicU64,
    last_error: StdMutex<Option<String>>,
}

impl SlaveSharedStatus {
    fn new() -> Self {
        Self {
            state: StdMutex::new("connecting".to_string()),
            viewport: StdMutex::new((DEFAULT_VP_W, DEFAULT_VP_H)),
            dispatched: AtomicU64::new(0),
            errors: AtomicU64::new(0),
            last_error: StdMutex::new(None),
        }
    }

    fn set_connected(&self, vp: (f64, f64)) {
        *self.state.lock().unwrap() = "connected".to_string();
        *self.viewport.lock().unwrap() = vp;
        *self.last_error.lock().unwrap() = None;
    }

    fn set_error(&self, msg: String) {
        *self.state.lock().unwrap() = "error".to_string();
        *self.last_error.lock().unwrap() = Some(msg);
    }

    fn set_disconnected(&self) {
        *self.state.lock().unwrap() = "disconnected".to_string();
    }

    fn snapshot(&self, profile_id: &str, protocol: &str) -> SlaveStatusJson {
        let (w, h) = *self.viewport.lock().unwrap();
        SlaveStatusJson {
            profile_id: profile_id.to_string(),
            protocol: protocol.to_string(),
            state: self.state.lock().unwrap().clone(),
            viewport: SlaveViewportJson {
                width: w,
                height: h,
            },
            dispatched: self.dispatched.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }
}

enum SlaveCommand {
    Input {
        event: SyncInputEvent,
        reply: Option<oneshot::Sender<SlaveDispatchResult>>,
    },
    Navigate {
        url: String,
        reply: Option<oneshot::Sender<Result<(), String>>>,
    },
    Tab {
        op: TabOp,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Shutdown,
}

struct SlaveHandle {
    profile_id: String,
    protocol: String,
    tx: mpsc::Sender<SlaveCommand>,
    move_slot: Arc<MoveCoalescer>,
    status: Arc<SlaveSharedStatus>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Default)]
struct SessionStats {
    events_captured: AtomicU64,
    events_dispatched: AtomicU64,
    events_dropped: AtomicU64,
}

fn spawn_slave_worker(
    endpoint: TargetEndpoint,
    runtime: BrowserRuntimeManager,
    options: Arc<StdMutex<SyncOptions>>,
    viewport_gen: Arc<AtomicU64>,
    stats: Arc<SessionStats>,
) -> (SlaveHandle, oneshot::Receiver<()>) {
    let (tx, mut rx) = mpsc::channel::<SlaveCommand>(SLAVE_CMD_CAPACITY);
    let move_slot = Arc::new(MoveCoalescer::default());
    let move_slot_w = move_slot.clone();
    let status = Arc::new(SlaveSharedStatus::new());
    let status_w = status.clone();
    let (ready_tx, ready_rx) = oneshot::channel::<()>();

    let profile_id = endpoint.profile_id.clone();
    let protocol = endpoint.protocol.clone();

    let task = tokio::spawn(async move {
        let mut conn: Option<ProtocolConn> = match ProtocolConn::connect(&endpoint, &runtime).await {
            Ok(c) => {
                status_w.set_connected(c.viewport_css);
                Some(c)
            }
            Err(e) => {
                status_w.set_error(format!("{e:#}"));
                None
            }
        };
        let _ = ready_tx.send(());

        let mut jitter_state = JitterState::default();
        let mut seen_vp_gen = viewport_gen.load(Ordering::Relaxed);
        let mut last_move_flush = Instant::now() - Duration::from_secs(1);

        loop {
            let cur_opts = *options.lock().unwrap();
            let throttle = Duration::from_millis(cur_opts.move_throttle_ms as u64);

            // Compute whether a pending mouseMove is eligible now or needs a short throttle timer.
            let flush_wait: Option<Duration> = if move_slot_w.has_pending() {
                let elapsed = last_move_flush.elapsed();
                if elapsed >= throttle {
                    Some(Duration::ZERO)
                } else {
                    Some(throttle - elapsed)
                }
            } else {
                None
            };

            enum Wake {
                Cmd(Option<SlaveCommand>),
                FlushMove,
                MoveNotified,
                Incoming(Option<std::result::Result<TungMsg, tokio_tungstenite::tungstenite::Error>>),
            }

            let wake = match (conn.as_mut(), flush_wait) {
                // Prioritize queued control/click/key/shutdown commands before flushing a due
                // mouseMove so jitterDelayMs >= moveThrottleMs (or slow reconnects) never starves rx.
                (_, Some(d)) if d.is_zero() => match rx.try_recv() {
                    Ok(cmd) => Wake::Cmd(Some(cmd)),
                    Err(mpsc::error::TryRecvError::Disconnected) => Wake::Cmd(None),
                    Err(mpsc::error::TryRecvError::Empty) => Wake::FlushMove,
                },
                (Some(c), Some(d)) => {
                    tokio::select! {
                        biased;
                        cmd = rx.recv() => Wake::Cmd(cmd),
                        _ = tokio::time::sleep(d) => Wake::FlushMove,
                        msg = c.ws.next() => Wake::Incoming(msg),
                    }
                }
                (None, Some(d)) => {
                    tokio::select! {
                        biased;
                        cmd = rx.recv() => Wake::Cmd(cmd),
                        _ = tokio::time::sleep(d) => Wake::FlushMove,
                    }
                }
                (Some(c), None) => {
                    tokio::select! {
                        biased;
                        cmd = rx.recv() => Wake::Cmd(cmd),
                        _ = move_slot_w.notified() => Wake::MoveNotified,
                        msg = c.ws.next() => Wake::Incoming(msg),
                    }
                }
                (None, None) => {
                    tokio::select! {
                        biased;
                        cmd = rx.recv() => Wake::Cmd(cmd),
                        _ = move_slot_w.notified() => Wake::MoveNotified,
                    }
                }
            };

            match wake {
                Wake::MoveNotified => continue,
                Wake::Incoming(Some(msg)) => {
                    if let Some(ref mut c) = conn {
                        if let Err(e) = c.drain_incoming(msg).await {
                            status_w.set_error(format!("{e:#}"));
                            conn = None;
                        }
                    }
                }
                Wake::Incoming(None) => {
                    status_w.set_error("WebSocket closed by browser".to_string());
                    conn = None;
                }
                Wake::FlushMove => {
                    if let Some(mv) = move_slot_w.take() {
                        let opts_now = *options.lock().unwrap();
                        let res = execute_slave_input(
                            &mut conn,
                            &endpoint,
                            &runtime,
                            &status_w,
                            &viewport_gen,
                            &mut seen_vp_gen,
                            &stats,
                            opts_now,
                            &mut jitter_state,
                            SyncInputEvent::MouseMove {
                                rx: mv.rx,
                                ry: mv.ry,
                                button: mv.button,
                                buttons: mv.buttons,
                                modifiers: mv.modifiers,
                            },
                        )
                        .await;
                        last_move_flush = Instant::now();
                        let _ = res;
                    }
                }
                Wake::Cmd(None) | Wake::Cmd(Some(SlaveCommand::Shutdown)) => {
                    break;
                }
                Wake::Cmd(Some(SlaveCommand::Input { event, reply })) => {
                    let opts_now = *options.lock().unwrap();
                    // Flush any queued latest-wins mouseMove immediately right before mouseDown
                    // (hover target) or mouseUp (final drag position).
                    if matches!(
                        event,
                        SyncInputEvent::MouseDown { .. } | SyncInputEvent::MouseUp { .. }
                    ) {
                        if let Some(mv) = move_slot_w.take() {
                            let _ = execute_slave_input(
                                &mut conn,
                                &endpoint,
                                &runtime,
                                &status_w,
                                &viewport_gen,
                                &mut seen_vp_gen,
                                &stats,
                                opts_now,
                                &mut jitter_state,
                                SyncInputEvent::MouseMove {
                                    rx: mv.rx,
                                    ry: mv.ry,
                                    button: mv.button,
                                    buttons: mv.buttons,
                                    modifiers: mv.modifiers,
                                },
                            )
                            .await;
                            last_move_flush = Instant::now();
                        }
                    } else if matches!(event, SyncInputEvent::MouseMove { .. }) {
                        // A synchronous dispatch(mouseMove, wait:true) supersedes any older coalesced move.
                        let _ = move_slot_w.take();
                        last_move_flush = Instant::now();
                    }

                    let res = execute_slave_input(
                        &mut conn,
                        &endpoint,
                        &runtime,
                        &status_w,
                        &viewport_gen,
                        &mut seen_vp_gen,
                        &stats,
                        opts_now,
                        &mut jitter_state,
                        event,
                    )
                    .await;
                    if let Some(tx_reply) = reply {
                        let _ = tx_reply.send(res);
                    }
                }
                Wake::Cmd(Some(SlaveCommand::Navigate { url, reply })) => {
                    let out = ensure_connected(&mut conn, &endpoint, &runtime, &status_w)
                        .await
                        .and_then(|_| Ok(()));
                    let res = match out {
                        Ok(()) => {
                            let c = conn.as_mut().unwrap();
                            match c.navigate(&url).await {
                                Ok(()) => {
                                    status_w.dispatched.fetch_add(1, Ordering::Relaxed);
                                    stats.events_dispatched.fetch_add(1, Ordering::Relaxed);
                                    Ok(())
                                }
                                Err(e) => {
                                    let msg = format!("{e:#}");
                                    status_w.errors.fetch_add(1, Ordering::Relaxed);
                                    status_w.set_error(msg.clone());
                                    if is_transport_error(&msg) {
                                        conn = None;
                                    }
                                    Err(msg)
                                }
                            }
                        }
                        Err(e) => Err(e),
                    };
                    if let Some(tx_reply) = reply {
                        let _ = tx_reply.send(res);
                    }
                }
                Wake::Cmd(Some(SlaveCommand::Tab { op, reply })) => {
                    let res = match ensure_connected(&mut conn, &endpoint, &runtime, &status_w).await
                    {
                        Ok(()) => {
                            let c = conn.as_mut().unwrap();
                            match c.tab_op(&op, &endpoint, &runtime).await {
                                Ok(()) => {
                                    *status_w.viewport.lock().unwrap() = c.viewport_css;
                                    status_w.dispatched.fetch_add(1, Ordering::Relaxed);
                                    stats.events_dispatched.fetch_add(1, Ordering::Relaxed);
                                    Ok(())
                                }
                                Err(e) => {
                                    let msg = format!("{e:#}");
                                    status_w.errors.fetch_add(1, Ordering::Relaxed);
                                    status_w.set_error(msg.clone());
                                    if is_transport_error(&msg) {
                                        conn = None;
                                    }
                                    Err(msg)
                                }
                            }
                        }
                        Err(e) => Err(e),
                    };
                    let _ = reply.send(res);
                }
            }
        }

        if let Some(c) = conn {
            c.close().await;
        }
        status_w.set_disconnected();
    });

    (
        SlaveHandle {
            profile_id,
            protocol,
            tx,
            move_slot,
            status,
            task,
        },
        ready_rx,
    )
}

fn is_transport_error(msg: &str) -> bool {
    let low = msg.to_ascii_lowercase();
    low.contains("closed")
        || low.contains("timed out")
        || low.contains("connection")
        || low.contains("reset")
        || low.contains("broken pipe")
}

async fn ensure_connected(
    conn: &mut Option<ProtocolConn>,
    endpoint: &TargetEndpoint,
    runtime: &BrowserRuntimeManager,
    status: &SlaveSharedStatus,
) -> Result<(), String> {
    if conn.is_some() {
        return Ok(());
    }
    match ProtocolConn::connect(endpoint, runtime).await {
        Ok(c) => {
            status.set_connected(c.viewport_css);
            *conn = Some(c);
            Ok(())
        }
        Err(e) => {
            let msg = format!("{e:#}");
            status.errors.fetch_add(1, Ordering::Relaxed);
            status.set_error(msg.clone());
            Err(msg)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_slave_input(
    conn: &mut Option<ProtocolConn>,
    endpoint: &TargetEndpoint,
    runtime: &BrowserRuntimeManager,
    status: &SlaveSharedStatus,
    viewport_gen: &AtomicU64,
    seen_vp_gen: &mut u64,
    stats: &SessionStats,
    opts: SyncOptions,
    jitter_state: &mut JitterState,
    event: SyncInputEvent,
) -> SlaveDispatchResult {
    let delay_ms = if opts.jitter_delay_ms > 0 {
        rand::thread_rng().gen_range(0..=opts.jitter_delay_ms)
    } else {
        0
    };
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms as u64)).await;
    }

    if let Err(err) = ensure_connected(conn, endpoint, runtime, status).await {
        return SlaveDispatchResult {
            profile_id: endpoint.profile_id.clone(),
            ok: false,
            x: None,
            y: None,
            delay_ms,
            error: Some(err),
        };
    }

    let c = conn.as_mut().unwrap();
    let cur_gen = viewport_gen.load(Ordering::Relaxed);
    if cur_gen != *seen_vp_gen {
        *seen_vp_gen = cur_gen;
        c.refresh_viewport(endpoint, runtime).await;
        *status.viewport.lock().unwrap() = c.viewport_css;
    }

    match c.dispatch_input(&event, opts.jitter_px, jitter_state).await {
        Ok((x, y)) => {
            status.dispatched.fetch_add(1, Ordering::Relaxed);
            stats.events_dispatched.fetch_add(1, Ordering::Relaxed);
            SlaveDispatchResult {
                profile_id: endpoint.profile_id.clone(),
                ok: true,
                x,
                y,
                delay_ms,
                error: None,
            }
        }
        Err(e) => {
            let msg = format!("{e:#}");
            status.errors.fetch_add(1, Ordering::Relaxed);
            status.set_error(msg.clone());
            if is_transport_error(&msg) {
                *conn = None;
            }
            SlaveDispatchResult {
                profile_id: endpoint.profile_id.clone(),
                ok: false,
                x: None,
                y: None,
                delay_ms,
                error: Some(msg),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Win32 Low-Level Hook Thread (Lock-Free <10 µs Callbacks + RAII HookGuard)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_hook {
    use super::*;
    use std::cell::RefCell;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    use std::ptr::{null, null_mut};
    use std::sync::atomic::AtomicU32;

    use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, GetKeyState, GetKeyboardLayout, ToUnicodeEx, VK_CAPITAL, VK_CONTROL,
        VK_LWIN, VK_MENU, VK_NUMLOCK, VK_P, VK_RWIN, VK_S, VK_SHIFT,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, GetAncestor, GetForegroundWindow, GetMessageW, PeekMessageW,
        PostThreadMessageW, SetWindowsHookExW, UnhookWindowsHookEx, GA_ROOT, HHOOK,
        KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_INJECTED, LLMHF_INJECTED, MSG, MSLLHOOKSTRUCT,
        PM_NOREMOVE, WHEEL_DELTA, WH_KEYBOARD_LL, WH_MOUSE_LL, WM_KEYDOWN, WM_KEYUP,
        WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE,
        WM_MOUSEWHEEL, WM_QUIT, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SYSKEYDOWN, WM_SYSKEYUP,
        WM_XBUTTONDOWN, WM_XBUTTONUP, XBUTTON1, XBUTTON2,
    };

    #[derive(Debug, Clone, Copy)]
    pub(super) enum RawHookEvent {
        Mouse {
            msg: u32,
            x: i32,
            y: i32,
            mouse_data: u32,
            time: u32,
            modifiers: u32,
        },
        Key {
            vk: u32,
            scan: u32,
            extended: bool,
            is_down: bool,
            modifiers: u32,
            caps_on: bool,
            num_on: bool,
        },
        Hotkey(EmergencyHotkey),
    }

    /// Per-session hook control block shared exclusively between one `ActiveSession` and its
    /// dedicated `kameleo-input-hook` OS thread (zero global mutable state across sessions).
    pub(super) struct HookShared {
        master_hwnd: isize,
        paused: AtomicBool,
        enabled_mask: AtomicU8,
        quit_flag: AtomicBool,
        thread_id: AtomicU32,
        dropped: AtomicU64,
    }

    impl HookShared {
        fn new(master_hwnd: isize, mask: u8) -> Arc<Self> {
            Arc::new(Self {
                master_hwnd,
                paused: AtomicBool::new(false),
                enabled_mask: AtomicU8::new(mask),
                quit_flag: AtomicBool::new(false),
                thread_id: AtomicU32::new(0),
                dropped: AtomicU64::new(0),
            })
        }

        pub(super) fn set_paused(&self, paused: bool) {
            self.paused.store(paused, Ordering::Release);
        }

        pub(super) fn set_options_mask(&self, mask: u8) {
            self.enabled_mask.store(mask, Ordering::Release);
        }

        pub(super) fn take_dropped_count(&self) -> u64 {
            self.dropped.swap(0, Ordering::Relaxed)
        }

        pub(super) fn signal_quit(&self) {
            self.quit_flag.store(true, Ordering::Release);
            let tid = self.thread_id.load(Ordering::Acquire);
            if tid != 0 {
                for attempt in 0..5 {
                    let ok = unsafe { PostThreadMessageW(tid, WM_QUIT, 0, 0) };
                    if ok != 0 {
                        break;
                    }
                    if attempt < 4 {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            }
        }
    }

    struct HookCtx {
        tx: mpsc::Sender<RawHookEvent>,
        shared: Arc<HookShared>,
        pause_hotkey_held: bool,
        stop_hotkey_held: bool,
    }

    // `WH_MOUSE_LL` / `WH_KEYBOARD_LL` callbacks execute strictly synchronously on the thread
    // that installed them; keeping `HookCtx` thread-local eliminates all cross-thread raw-pointer
    // sharing, UAF, and double-free hazards if an old hook thread is slow to drain.
    thread_local! {
        static HOOK_CTX: RefCell<Option<HookCtx>> = const { RefCell::new(None) };
    }

    struct HookGuard {
        mouse: HHOOK,
        keyboard: HHOOK,
    }

    impl Drop for HookGuard {
        fn drop(&mut self) {
            // Unhook FIRST on the installing thread so Windows cannot re-enter mouse_proc / kbd_proc.
            unsafe {
                if !self.mouse.is_null() {
                    let _ = UnhookWindowsHookEx(self.mouse);
                    self.mouse = null_mut();
                }
                if !self.keyboard.is_null() {
                    let _ = UnhookWindowsHookEx(self.keyboard);
                    self.keyboard = null_mut();
                }
            }
            let _ = HOOK_CTX.try_with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut() {
                    *slot = None;
                }
            });
        }
    }

    #[inline]
    unsafe fn current_cdp_modifiers() -> u32 {
        let mut m = 0u32;
        if GetAsyncKeyState(VK_MENU as i32) < 0 {
            m |= MOD_ALT;
        }
        if GetAsyncKeyState(VK_CONTROL as i32) < 0 {
            m |= MOD_CTRL;
        }
        if GetAsyncKeyState(VK_LWIN as i32) < 0 || GetAsyncKeyState(VK_RWIN as i32) < 0 {
            m |= MOD_META;
        }
        if GetAsyncKeyState(VK_SHIFT as i32) < 0 {
            m |= MOD_SHIFT;
        }
        m
    }

    #[inline]
    unsafe fn foreground_matches_master(target: isize) -> bool {
        if target == 0 {
            return false;
        }
        let fg = GetForegroundWindow();
        if fg.is_null() {
            return false;
        }
        if (fg as isize) == target {
            return true;
        }
        let root = GetAncestor(fg, GA_ROOT);
        !root.is_null() && (root as isize) == target
    }

    unsafe extern "system" fn mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if code < 0 || lparam == 0 {
                return;
            }
            let ms = &*(lparam as *const MSLLHOOKSTRUCT);
            if (ms.flags & LLMHF_INJECTED) != 0 {
                return;
            }
            let msg = wparam as u32;
            let _ = HOOK_CTX.try_with(|cell| {
                let Ok(borrow) = cell.try_borrow() else {
                    return;
                };
                let Some(ref ctx) = *borrow else {
                    return;
                };
                if ctx.shared.quit_flag.load(Ordering::Relaxed)
                    || ctx.shared.paused.load(Ordering::Relaxed)
                {
                    return;
                }
                let mask = ctx.shared.enabled_mask.load(Ordering::Relaxed);
                let wanted = match msg {
                    WM_MOUSEMOVE => (mask & MASK_MOUSE_MOVE) != 0,
                    WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP
                    | WM_MBUTTONDOWN | WM_MBUTTONUP | WM_XBUTTONDOWN | WM_XBUTTONUP => {
                        (mask & MASK_MOUSE_CLICK) != 0
                    }
                    WM_MOUSEWHEEL | WM_MOUSEHWHEEL => (mask & MASK_MOUSE_WHEEL) != 0,
                    _ => false,
                };
                if wanted && foreground_matches_master(ctx.shared.master_hwnd) {
                    let modifiers = current_cdp_modifiers();
                    let ev = RawHookEvent::Mouse {
                        msg,
                        x: ms.pt.x,
                        y: ms.pt.y,
                        mouse_data: ms.mouseData,
                        time: ms.time,
                        modifiers,
                    };
                    if ctx.tx.try_send(ev).is_err() {
                        ctx.shared.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }));
        CallNextHookEx(null_mut(), code, wparam, lparam)
    }

    unsafe extern "system" fn kbd_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if code < 0 || lparam == 0 {
                return;
            }
            let kb = &*(lparam as *const KBDLLHOOKSTRUCT);
            if (kb.flags & LLKHF_INJECTED) != 0 {
                return;
            }
            let msg = wparam as u32;
            let is_down = msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN;
            let is_up = msg == WM_KEYUP || msg == WM_SYSKEYUP;
            if !is_down && !is_up {
                return;
            }
            let _ = HOOK_CTX.try_with(|cell| {
                let Ok(mut borrow) = cell.try_borrow_mut() else {
                    return;
                };
                let Some(ref mut ctx) = *borrow else {
                    return;
                };
                if ctx.shared.quit_flag.load(Ordering::Relaxed) {
                    return;
                }
                if is_up {
                    if kb.vkCode == VK_P as u32 {
                        ctx.pause_hotkey_held = false;
                    } else if kb.vkCode == VK_S as u32 {
                        ctx.stop_hotkey_held = false;
                    }
                }
                let modifiers = current_cdp_modifiers();
                // Emergency hotkeys work even when master is NOT foreground, debounced until key-up.
                if let Some(hk) = classify_emergency_hotkey(
                    kb.vkCode,
                    is_down,
                    (modifiers & MOD_CTRL) != 0,
                    (modifiers & MOD_ALT) != 0,
                    (modifiers & MOD_SHIFT) != 0,
                ) {
                    let should_fire = match hk {
                        EmergencyHotkey::TogglePause => {
                            let first = !ctx.pause_hotkey_held;
                            ctx.pause_hotkey_held = true;
                            first
                        }
                        EmergencyHotkey::Stop => {
                            let first = !ctx.stop_hotkey_held;
                            ctx.stop_hotkey_held = true;
                            first
                        }
                    };
                    if should_fire && ctx.tx.try_send(RawHookEvent::Hotkey(hk)).is_err() {
                        ctx.shared.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                } else if !ctx.shared.paused.load(Ordering::Relaxed)
                    && (ctx.shared.enabled_mask.load(Ordering::Relaxed) & MASK_KEYBOARD) != 0
                    && foreground_matches_master(ctx.shared.master_hwnd)
                {
                    // Read CapsLock/NumLock on the hook thread (which pumps a Win32 message queue).
                    let caps_on = (GetKeyState(VK_CAPITAL as i32) & 1) != 0;
                    let num_on = (GetKeyState(VK_NUMLOCK as i32) & 1) != 0;
                    let ev = RawHookEvent::Key {
                        vk: kb.vkCode,
                        scan: kb.scanCode,
                        extended: (kb.flags & LLKHF_EXTENDED) != 0,
                        is_down,
                        modifiers,
                        caps_on,
                        num_on,
                    };
                    if ctx.tx.try_send(ev).is_err() {
                        ctx.shared.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }));
        CallNextHookEx(null_mut(), code, wparam, lparam)
    }

    pub(super) struct HookThreadHandle {
        shared: Arc<HookShared>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl HookThreadHandle {
        pub(super) fn spawn(
            master_hwnd: isize,
            options: SyncOptions,
        ) -> Result<(Self, Arc<HookShared>, mpsc::Receiver<RawHookEvent>)> {
            let (tx, rx) = mpsc::channel::<RawHookEvent>(HOOK_CHANNEL_CAPACITY);
            let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
            let shared = HookShared::new(master_hwnd, options.hook_mask());
            let shared_t = shared.clone();

            let join = std::thread::Builder::new()
                .name("kameleo-input-hook".to_string())
                .spawn(move || {
                    windows_mgr::ensure_dpi_aware();
                    // Force Win32 message queue creation BEFORE publishing tid so PostThreadMessageW works immediately.
                    let mut msg: MSG = unsafe { std::mem::zeroed() };
                    unsafe {
                        let _ = PeekMessageW(&mut msg, null_mut(), 0, 0, PM_NOREMOVE);
                    }
                    let tid = unsafe { GetCurrentThreadId() };
                    shared_t.thread_id.store(tid, Ordering::Release);

                    if shared_t.quit_flag.load(Ordering::Acquire) {
                        return;
                    }

                    HOOK_CTX.with(|cell| {
                        *cell.borrow_mut() = Some(HookCtx {
                            tx,
                            shared: shared_t.clone(),
                            pause_hotkey_held: false,
                            stop_hotkey_held: false,
                        });
                    });

                    let hmod = unsafe { GetModuleHandleW(null()) };
                    let mouse = unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_proc), hmod, 0) };
                    let keyboard =
                        unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(kbd_proc), hmod, 0) };
                    let _guard = HookGuard { mouse, keyboard };
                    if mouse.is_null() || keyboard.is_null() {
                        let _ = init_tx.send(Err("SetWindowsHookExW failed".to_string()));
                        return;
                    }
                    if shared_t.quit_flag.load(Ordering::Acquire) {
                        return;
                    }
                    let _ = init_tx.send(Ok(()));

                    while !shared_t.quit_flag.load(Ordering::Acquire) {
                        let rc = unsafe { GetMessageW(&mut msg, null_mut(), 0, 0) };
                        if rc <= 0 {
                            break;
                        }
                    }
                })
                .map_err(|e| anyhow!("Failed to spawn hook thread: {e}"))?;

            match init_rx.recv_timeout(Duration::from_secs(3)) {
                Ok(Ok(())) => Ok((
                    Self {
                        shared: shared.clone(),
                        join: Some(join),
                    },
                    shared,
                    rx,
                )),
                Ok(Err(e)) => {
                    shared.signal_quit();
                    let _ = join.join();
                    Err(anyhow!(e))
                }
                Err(_) => {
                    // Explicitly signal cancellation so a slow-starting hook thread exits immediately.
                    shared.signal_quit();
                    let _ = std::thread::Builder::new()
                        .name("kameleo-hook-timeout-join".to_string())
                        .spawn(move || {
                            let _ = join.join();
                        });
                    Err(anyhow!("Timed out waiting for Win32 input hook thread startup"))
                }
            }
        }

        pub(super) fn stop(mut self) {
            self.shared.signal_quit();
            if let Some(j) = self.join.take() {
                // Bounded wait on a helper thread so tokio workers are never blocked indefinitely.
                let (done_tx, done_rx) = std::sync::mpsc::sync_channel::<()>(1);
                let _ = std::thread::Builder::new()
                    .name("kameleo-hook-join".to_string())
                    .spawn(move || {
                        let _ = j.join();
                        let _ = done_tx.send(());
                    });
                let _ = done_rx.recv_timeout(Duration::from_millis(800));
            }
        }
    }

    impl Drop for HookThreadHandle {
        fn drop(&mut self) {
            self.shared.signal_quit();
        }
    }

    /// Translate `(vk, scan, modifiers)` to UTF-16 text on the consumer thread using
    /// `ToUnicodeEx` with non-destructive dead-key flag `0x04` (Win10 1607+).
    pub(super) fn translate_vk_text(
        vk: u32,
        scan: u32,
        modifiers: u32,
        master_thread_id: u32,
        caps_on: bool,
        num_on: bool,
    ) -> (Option<String>, Option<String>) {
        // Skip text synthesis for Ctrl/Alt/Meta combos so shortcuts stay rawKeyDown.
        if (modifiers & (MOD_CTRL | MOD_ALT | MOD_META)) != 0 {
            return (None, None);
        }
        let hkl = unsafe { GetKeyboardLayout(master_thread_id) };

        let call_to_unicode = |with_shift: bool| -> Option<String> {
            let mut ks = [0u8; 256];
            if with_shift {
                ks[VK_SHIFT as usize] = 0x80;
            }
            if caps_on {
                ks[VK_CAPITAL as usize] = 0x01;
            }
            if num_on {
                ks[VK_NUMLOCK as usize] = 0x01;
            }
            let mut buf = [0u16; 8];
            // 0x04 = do not change keyboard state (preserves dead keys on Win10 1607+).
            let rc = unsafe {
                ToUnicodeEx(
                    vk,
                    scan,
                    ks.as_ptr(),
                    buf.as_mut_ptr(),
                    buf.len() as i32,
                    0x04,
                    hkl,
                )
            };
            if rc > 0 {
                let s = String::from_utf16_lossy(&buf[..(rc as usize).min(buf.len())]);
                if s.chars().all(|c| !c.is_control() || c == '\r' || c == '\t') && !s.is_empty() {
                    if s == "\r" || s == "\t" {
                        return Some(s);
                    }
                    if !s.chars().any(char::is_control) {
                        return Some(s);
                    }
                }
            }
            None
        };

        let shift = (modifiers & MOD_SHIFT) != 0;
        let text = call_to_unicode(shift);
        let unmod = if shift {
            call_to_unicode(false)
        } else {
            text.clone()
        };
        (text, unmod)
    }

    pub(super) fn decode_mouse_event(
        msg: u32,
        x: i32,
        y: i32,
        mouse_data: u32,
        time: u32,
        modifiers: u32,
        content: ContentRect,
        held_buttons: &mut u32,
        clicks: &mut ClickTracker,
    ) -> Option<SyncInputEvent> {
        let hi_word = ((mouse_data >> 16) & 0xFFFF) as u16;
        // Release held buttons even if the pointer dragged outside the content viewport,
        // clamping coordinates to [0, 1] so drags and JitterState::held never stick.
        if matches!(
            msg,
            WM_LBUTTONUP | WM_RBUTTONUP | WM_MBUTTONUP | WM_XBUTTONUP
        ) {
            let btn = match msg {
                WM_LBUTTONUP => MouseButton::Left,
                WM_RBUTTONUP => MouseButton::Right,
                WM_MBUTTONUP => MouseButton::Middle,
                WM_XBUTTONUP => match hi_word {
                    XBUTTON1 => MouseButton::Back,
                    XBUTTON2 => MouseButton::Forward,
                    _ => return None,
                },
                _ => unreachable!(),
            };
            let was_held = (*held_buttons & btn.mask_bit()) != 0;
            let coords = match normalize_screen_point(x, y, content) {
                Some(c) => c,
                None if was_held && content.width > 0 && content.height > 0 => (
                    ((x.saturating_sub(content.x)) as f64 / content.width as f64).clamp(0.0, 1.0),
                    ((y.saturating_sub(content.y)) as f64 / content.height as f64).clamp(0.0, 1.0),
                ),
                None => return None,
            };
            *held_buttons &= !btn.mask_bit();
            let cc = clicks.current_for(btn);
            return Some(SyncInputEvent::MouseUp {
                rx: coords.0,
                ry: coords.1,
                button: btn,
                buttons: *held_buttons,
                click_count: cc,
                modifiers,
            });
        }

        let (rx, ry) = normalize_screen_point(x, y, content)?;
        match msg {
            WM_MOUSEMOVE => Some(SyncInputEvent::MouseMove {
                rx,
                ry,
                button: MouseButton::None,
                buttons: *held_buttons,
                modifiers,
            }),
            WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN | WM_XBUTTONDOWN => {
                let btn = match msg {
                    WM_LBUTTONDOWN => MouseButton::Left,
                    WM_RBUTTONDOWN => MouseButton::Right,
                    WM_MBUTTONDOWN => MouseButton::Middle,
                    WM_XBUTTONDOWN => match hi_word {
                        XBUTTON1 => MouseButton::Back,
                        XBUTTON2 => MouseButton::Forward,
                        _ => return None,
                    },
                    _ => unreachable!(),
                };
                *held_buttons |= btn.mask_bit();
                let cc = clicks.register_down(btn, x, y, time);
                Some(SyncInputEvent::MouseDown {
                    rx,
                    ry,
                    button: btn,
                    buttons: *held_buttons,
                    click_count: cc,
                    modifiers,
                })
            }
            WM_MOUSEWHEEL => {
                let notches = (hi_word as i16) as f64 / (WHEEL_DELTA as f64);
                // Positive Win32 wheel delta = scroll up -> negative DOM deltaY.
                Some(SyncInputEvent::MouseWheel {
                    rx,
                    ry,
                    delta_x: 0.0,
                    delta_y: -notches * 100.0,
                    modifiers,
                })
            }
            WM_MOUSEHWHEEL => {
                let notches = (hi_word as i16) as f64 / (WHEEL_DELTA as f64);
                Some(SyncInputEvent::MouseWheel {
                    rx,
                    ry,
                    delta_x: notches * 100.0,
                    delta_y: 0.0,
                    modifiers,
                })
            }
            _ => None,
        }
    }

    /// Synthesize `KeyUp` events for every currently held key (e.g. `Ctrl`/`Alt`/`Shift` pressed
    /// right before triggering an emergency pause/stop hotkey) and clear `held_vks`.
    pub(super) fn drain_held_key_ups(
        held_vks: &mut HashMap<u32, (String, String, u32)>,
    ) -> Vec<SyncInputEvent> {
        let mut out = Vec::with_capacity(held_vks.len());
        for (vk, (key, code, location)) in held_vks.drain() {
            out.push(SyncInputEvent::KeyUp {
                key,
                code,
                key_code: vk,
                modifiers: 0,
                location,
            });
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Optional Read-Only Master Navigation Listener
// ---------------------------------------------------------------------------

enum MasterNavCmd {
    Navigate {
        url: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Tab {
        op: TabOp,
        reply: oneshot::Sender<Result<(), String>>,
    },
    InsertText {
        text: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Shutdown,
}

struct MasterNavHandle {
    tx: mpsc::Sender<MasterNavCmd>,
    task: tokio::task::JoinHandle<()>,
}

fn spawn_master_nav_listener(
    endpoint: TargetEndpoint,
    runtime: BrowserRuntimeManager,
    manager: Arc<SyncManager>,
) -> MasterNavHandle {
    let (tx, mut rx) = mpsc::channel::<MasterNavCmd>(64);
    let task = tokio::spawn(async move {
        let mut conn = match ProtocolConn::connect(&endpoint, &runtime).await {
            Ok(mut c) => {
                if let Err(e) = c.enable_master_nav_events().await {
                    tracing::warn!("sync master nav listener enable failed: {e:#}");
                    c.close().await;
                    return;
                }
                c
            }
            Err(e) => {
                tracing::warn!("sync master nav listener connect failed: {e:#}");
                return;
            }
        };
        let mut last_url: Option<String> = None;
        let mut dummy_jitter = JitterState::default();

        loop {
            tokio::select! {
                biased;
                cmd = rx.recv() => {
                    match cmd {
                        None | Some(MasterNavCmd::Shutdown) => break,
                        Some(MasterNavCmd::Navigate { url, reply }) => {
                            last_url = Some(url.clone());
                            let r = conn.navigate(&url).await.map_err(|e| format!("{e:#}"));
                            let _ = reply.send(r);
                        }
                        Some(MasterNavCmd::Tab { op, reply }) => {
                            let r = conn.tab_op(&op, &endpoint, &runtime).await.map_err(|e| format!("{e:#}"));
                            let _ = reply.send(r);
                        }
                        Some(MasterNavCmd::InsertText { text, reply }) => {
                            let r = conn.dispatch_input(&SyncInputEvent::InsertText { text }, 0, &mut dummy_jitter)
                                .await
                                .map(|_| ())
                                .map_err(|e| format!("{e:#}"));
                            let _ = reply.send(r);
                        }
                    }
                }
                msg = conn.ws.next() => {
                    match msg {
                        Some(m) => {
                            if conn.drain_incoming(m).await.is_err() {
                                break;
                            }
                            let urls = std::mem::take(&mut conn.nav_events);
                            for url in urls {
                                if !is_safe_startup_url(&url) {
                                    continue;
                                }
                                if last_url.as_deref() == Some(url.as_str()) {
                                    continue;
                                }
                                last_url = Some(url.clone());
                                manager.forward_master_navigation(&url);
                            }
                        }
                        None => break,
                    }
                }
            }
        }
        conn.close().await;
    });
    MasterNavHandle { tx, task }
}

// ---------------------------------------------------------------------------
// SyncManager
// ---------------------------------------------------------------------------

struct ActiveSession {
    session_id: String,
    master_id: String,
    master_protocol: String,
    master_endpoint: TargetEndpoint,
    master_hwnd: isize,
    capture_hooks: bool,
    started_at: String,
    paused: Arc<AtomicBool>,
    options: Arc<StdMutex<SyncOptions>>,
    stats: Arc<SessionStats>,
    slaves: Vec<SlaveHandle>,
    #[cfg(windows)]
    hook_thread: Option<win_hook::HookThreadHandle>,
    #[cfg(windows)]
    hook_shared: Option<Arc<win_hook::HookShared>>,
    consumer_task: Option<tokio::task::JoinHandle<()>>,
    watchdog_task: Option<tokio::task::JoinHandle<()>>,
    master_nav: Option<MasterNavHandle>,
}

pub struct SyncManager {
    active_flag: AtomicBool,
    viewport_gen: Arc<AtomicU64>,
    last_stop_reason: StdMutex<Option<String>>,
    last_options: StdMutex<SyncOptions>,
    session: StdMutex<Option<ActiveSession>>,
    lifecycle_lock: AsyncMutex<()>,
}

impl SyncManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active_flag: AtomicBool::new(false),
            viewport_gen: Arc::new(AtomicU64::new(0)),
            last_stop_reason: StdMutex::new(None),
            last_options: StdMutex::new(SyncOptions::default()),
            session: StdMutex::new(None),
            lifecycle_lock: AsyncMutex::new(()),
        })
    }

    /// Lock-free check used by `/api/health` (`syncActive`).
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active_flag.load(Ordering::Acquire)
    }

    /// Mark cached master content rect & slave CSS viewports dirty (called after `POST /api/windows/arrange`).
    pub fn invalidate_viewports(&self) {
        self.viewport_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub fn status_json(&self) -> Value {
        let guard = self.session.lock().unwrap();
        if let Some(ref s) = *guard {
            #[cfg(windows)]
            if let Some(ref hs) = s.hook_shared {
                let extra_dropped = hs.take_dropped_count();
                if extra_dropped > 0 {
                    s.stats
                        .events_dropped
                        .fetch_add(extra_dropped, Ordering::Relaxed);
                }
            }
            let opts = *s.options.lock().unwrap();
            let slaves: Vec<SlaveStatusJson> = s
                .slaves
                .iter()
                .map(|sl| sl.status.snapshot(&sl.profile_id, &sl.protocol))
                .collect();
            json!({
                "active": true,
                "paused": s.paused.load(Ordering::Acquire),
                "captureHooks": s.capture_hooks,
                "hooksSupported": cfg!(windows),
                "stopHotkey": STOP_HOTKEY_LABEL,
                "pauseHotkey": PAUSE_HOTKEY_LABEL,
                "sessionId": s.session_id,
                "masterId": s.master_id,
                "masterProtocol": s.master_protocol,
                "masterHasWindow": s.master_hwnd != 0 && windows_mgr::is_window_valid(s.master_hwnd),
                "startedAt": s.started_at,
                "stopReason": Value::Null,
                "options": opts,
                "stats": {
                    "eventsCaptured": s.stats.events_captured.load(Ordering::Relaxed),
                    "eventsDispatched": s.stats.events_dispatched.load(Ordering::Relaxed),
                    "eventsDropped": s.stats.events_dropped.load(Ordering::Relaxed),
                },
                "slaves": slaves,
            })
        } else {
            let reason = self.last_stop_reason.lock().unwrap().clone();
            let opts = *self.last_options.lock().unwrap();
            json!({
                "active": false,
                "paused": false,
                "captureHooks": false,
                "hooksSupported": cfg!(windows),
                "stopHotkey": STOP_HOTKEY_LABEL,
                "pauseHotkey": PAUSE_HOTKEY_LABEL,
                "sessionId": Value::Null,
                "masterId": Value::Null,
                "masterProtocol": Value::Null,
                "masterHasWindow": false,
                "startedAt": Value::Null,
                "stopReason": reason,
                "options": opts,
                "stats": {
                    "eventsCaptured": 0,
                    "eventsDispatched": 0,
                    "eventsDropped": 0,
                },
                "slaves": [],
            })
        }
    }

    async fn stop_locked(&self, reason: &str) -> bool {
        let taken = self.session.lock().unwrap().take();
        self.active_flag.store(false, Ordering::Release);
        let Some(mut sess) = taken else {
            return false;
        };
        *self.last_options.lock().unwrap() = *sess.options.lock().unwrap();
        *self.last_stop_reason.lock().unwrap() = Some(reason.to_string());

        let cur_task_id = tokio::task::try_id();
        if let Some(wd) = sess.watchdog_task.take() {
            if cur_task_id != Some(wd.id()) {
                wd.abort();
            }
        }
        #[cfg(windows)]
        if let Some(ht) = sess.hook_thread.take() {
            let _ = tokio::task::spawn_blocking(move || ht.stop()).await;
        }
        if let Some(ct) = sess.consumer_task.take() {
            if cur_task_id != Some(ct.id()) {
                ct.abort();
            }
        }
        if let Some(mn) = sess.master_nav.take() {
            shutdown_master_nav(mn).await;
        }
        shutdown_slaves(sess.slaves).await;
        true
    }

    /// Gracefully stop any active synchronization session and remove all OS hooks.
    pub async fn stop(&self, reason: &str) -> bool {
        let _lock = self.lifecycle_lock.lock().await;
        self.stop_locked(reason).await
    }

    /// Hook called by `handle_stop_profile(id)` so stopping the master halts sync and
    /// stopping a slave cleanly detaches that slave without interrupting healthy slaves.
    pub async fn on_profile_stopped(&self, profile_id: &str) {
        let _lock = self.lifecycle_lock.lock().await;
        let is_master = {
            let guard = self.session.lock().unwrap();
            guard
                .as_ref()
                .is_some_and(|s| s.master_id == profile_id)
        };
        if is_master {
            self.stop_locked("master_stopped").await;
            return;
        }
        let removed: Vec<SlaveHandle> = {
            let mut guard = self.session.lock().unwrap();
            if let Some(ref mut s) = *guard {
                let mut kept = Vec::with_capacity(s.slaves.len());
                let mut drop_list = Vec::new();
                for sl in s.slaves.drain(..) {
                    if sl.profile_id == profile_id {
                        drop_list.push(sl);
                    } else {
                        kept.push(sl);
                    }
                }
                s.slaves = kept;
                drop_list
            } else {
                Vec::new()
            }
        };
        if !removed.is_empty() {
            shutdown_slaves(removed).await;
        }
    }

    fn set_paused_inner(&self, paused_opt: Option<bool>) -> Result<Value, ()> {
        let guard = self.session.lock().unwrap();
        let Some(ref s) = *guard else {
            return Err(());
        };
        let next = match paused_opt {
            Some(v) => {
                s.paused.store(v, Ordering::Release);
                v
            }
            None => !s.paused.fetch_xor(true, Ordering::AcqRel),
        };
        #[cfg(windows)]
        if let Some(ref hs) = s.hook_shared {
            hs.set_paused(next);
        }
        #[cfg(not(windows))]
        let _ = next;
        drop(guard);
        Ok(self.status_json())
    }

    fn forward_master_navigation(&self, url: &str) {
        let txs: Vec<mpsc::Sender<SlaveCommand>> = {
            let guard = self.session.lock().unwrap();
            let Some(ref s) = *guard else {
                return;
            };
            if s.paused.load(Ordering::Acquire) || !s.options.lock().unwrap().navigation {
                return;
            }
            s.stats.events_captured.fetch_add(1, Ordering::Relaxed);
            s.slaves.iter().map(|sl| sl.tx.clone()).collect()
        };
        for tx in txs {
            let _ = tx.try_send(SlaveCommand::Navigate {
                url: url.to_string(),
                reply: None,
            });
        }
    }

    /// Core non-blocking enqueue used by the Win32 hook consumer (and `wait: false` API calls).
    pub fn enqueue_event(&self, event: SyncInputEvent) -> usize {
        let targets: Vec<(mpsc::Sender<SlaveCommand>, Arc<MoveCoalescer>)>;
        let stats: Arc<SessionStats>;
        {
            let guard = self.session.lock().unwrap();
            let Some(ref s) = *guard else {
                return 0;
            };
            if s.paused.load(Ordering::Acquire) {
                return 0;
            }
            let opts = *s.options.lock().unwrap();
            if !event_allowed(&event, opts) {
                return 0;
            }
            s.stats.events_captured.fetch_add(1, Ordering::Relaxed);
            stats = s.stats.clone();
            targets = s
                .slaves
                .iter()
                .map(|sl| (sl.tx.clone(), sl.move_slot.clone()))
                .collect();
        }

        let mut sent = 0usize;
        if let SyncInputEvent::MouseMove {
            rx,
            ry,
            button,
            buttons,
            modifiers,
        } = event
        {
            for (_, slot) in targets {
                let replaced = slot.push(PendingMove {
                    rx,
                    ry,
                    button,
                    buttons,
                    modifiers,
                });
                if replaced {
                    stats.events_dropped.fetch_add(1, Ordering::Relaxed);
                }
                sent += 1;
            }
            return sent;
        }
        for (tx, _) in targets {
            if tx
                .try_send(SlaveCommand::Input {
                    event: event.clone(),
                    reply: None,
                })
                .is_ok()
            {
                sent += 1;
            } else {
                stats.events_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
        sent
    }

    /// Dispatch one input event through the active slave pipeline, awaiting all slave RPC
    /// completions (5 s cap) when `wait == true`.
    pub async fn dispatch_event(
        &self,
        event: SyncInputEvent,
        wait: bool,
    ) -> Result<(bool, bool, Vec<SlaveDispatchResult>), (StatusCode, &'static str, &'static str)>
    {
        if !wait {
            let (is_paused, allowed, ids) = {
                let guard = self.session.lock().unwrap();
                let Some(ref s) = *guard else {
                    return Err((
                        StatusCode::CONFLICT,
                        "sync_not_active",
                        "No active sync session",
                    ));
                };
                let paused = s.paused.load(Ordering::Acquire);
                let opts = *s.options.lock().unwrap();
                let allowed = event_allowed(&event, opts);
                let ids: Vec<String> = s.slaves.iter().map(|sl| sl.profile_id.clone()).collect();
                (paused, allowed, ids)
            };
            if is_paused || !allowed {
                return Ok((is_paused, !allowed, Vec::new()));
            }
            let _ = self.enqueue_event(event);
            let results = ids
                .into_iter()
                .map(|profile_id| SlaveDispatchResult {
                    profile_id,
                    ok: true,
                    x: None,
                    y: None,
                    delay_ms: 0,
                    error: None,
                })
                .collect();
            return Ok((false, false, results));
        }

        let targets: Vec<(String, mpsc::Sender<SlaveCommand>)> = {
            let guard = self.session.lock().unwrap();
            let Some(ref s) = *guard else {
                return Err((
                    StatusCode::CONFLICT,
                    "sync_not_active",
                    "No active sync session",
                ));
            };
            if s.paused.load(Ordering::Acquire) {
                return Ok((true, false, Vec::new()));
            }
            let opts = *s.options.lock().unwrap();
            if !event_allowed(&event, opts) {
                return Ok((false, true, Vec::new()));
            }
            s.stats.events_captured.fetch_add(1, Ordering::Relaxed);
            s.slaves
                .iter()
                .map(|sl| (sl.profile_id.clone(), sl.tx.clone()))
                .collect()
        };

        let mut waiters = Vec::with_capacity(targets.len());
        for (pid, tx) in targets {
            let (rtx, rrx) = oneshot::channel();
            let ev_clone = event.clone();
            waiters.push(async move {
                if tx
                    .send_timeout(
                        SlaveCommand::Input {
                            event: ev_clone,
                            reply: Some(rtx),
                        },
                        DISPATCH_WAIT_TIMEOUT,
                    )
                    .await
                    .is_err()
                {
                    return SlaveDispatchResult {
                        profile_id: pid,
                        ok: false,
                        x: None,
                        y: None,
                        delay_ms: 0,
                        error: Some("slave queue full or closed".to_string()),
                    };
                }
                match tokio::time::timeout(DISPATCH_WAIT_TIMEOUT, rrx).await {
                    Ok(Ok(r)) => r,
                    Ok(Err(_)) => SlaveDispatchResult {
                        profile_id: pid,
                        ok: false,
                        x: None,
                        y: None,
                        delay_ms: 0,
                        error: Some("slave worker terminated".to_string()),
                    },
                    Err(_) => SlaveDispatchResult {
                        profile_id: pid,
                        ok: false,
                        x: None,
                        y: None,
                        delay_ms: 0,
                        error: Some("dispatch wait timed out".to_string()),
                    },
                }
            });
        }
        let results = join_all(waiters).await;
        Ok((false, false, results))
    }

    async fn start_internal(
        self: &Arc<Self>,
        runtime: &BrowserRuntimeManager,
        master_endpoint: TargetEndpoint,
        mut slave_endpoints: Vec<TargetEndpoint>,
        capture_hooks: bool,
        master_hwnd: isize,
        master_thread_id: u32,
        options: SyncOptions,
    ) -> Result<Vec<String>, (StatusCode, &'static str, String)> {
        let _lock = self.lifecycle_lock.lock().await;
        self.stop_locked("replaced").await;

        // W2-B6: Re-verify liveness under `lifecycle_lock` so a concurrent `stop_profile` /
        // `stop_all` cannot leave a newly stopped master or slave inside `ActiveSession`.
        let mut newly_skipped: Vec<String> = Vec::new();
        if master_endpoint.verify_owner {
            if !runtime.is_running(&master_endpoint.profile_id) {
                return Err((
                    StatusCode::CONFLICT,
                    "master_not_running",
                    "Master profile is not running".to_string(),
                ));
            }
            if capture_hooks && !windows_mgr::is_window_valid(master_hwnd) {
                return Err((
                    StatusCode::CONFLICT,
                    "master_no_window",
                    "主控窗口无可见桌面窗口（可能为无头模式），请使用非无头窗口或关闭键鼠钩子仅用接口广播"
                        .to_string(),
                ));
            }
            let mut still_live = Vec::with_capacity(slave_endpoints.len());
            for ep in slave_endpoints {
                if runtime.is_running(&ep.profile_id) {
                    still_live.push(ep);
                } else {
                    newly_skipped.push(ep.profile_id);
                }
            }
            slave_endpoints = still_live;
            if slave_endpoints.is_empty() {
                return Err((
                    StatusCode::CONFLICT,
                    "no_running_slaves",
                    "None of the requested slave profiles are running".to_string(),
                ));
            }
        }

        let options = options.clamped();
        let options_arc = Arc::new(StdMutex::new(options));
        let paused_arc = Arc::new(AtomicBool::new(false));
        let stats_arc = Arc::new(SessionStats::default());

        let mut slaves = Vec::with_capacity(slave_endpoints.len());
        let mut ready_rxs = Vec::with_capacity(slave_endpoints.len());
        for ep in slave_endpoints {
            let (handle, rrx) = spawn_slave_worker(
                ep,
                runtime.clone(),
                options_arc.clone(),
                self.viewport_gen.clone(),
                stats_arc.clone(),
            );
            slaves.push(handle);
            ready_rxs.push(rrx);
        }

        // Wait concurrently (bounded) for initial CDP/Juggler handshakes so immediate
        // `/api/sync/status` & `/api/sync/dispatch` see live viewports without sleep flakiness.
        let _ = tokio::time::timeout(
            INITIAL_CONNECT_WAIT,
            join_all(ready_rxs.into_iter().map(|r| async move {
                let _ = r.await;
            })),
        )
        .await;

        // Re-check liveness after async handshake wait before installing OS hooks / storing session.
        if master_endpoint.verify_owner {
            if !runtime.is_running(&master_endpoint.profile_id) {
                shutdown_slaves(slaves).await;
                return Err((
                    StatusCode::CONFLICT,
                    "master_not_running",
                    "Master profile stopped while starting sync".to_string(),
                ));
            }
            if capture_hooks && !windows_mgr::is_window_valid(master_hwnd) {
                shutdown_slaves(slaves).await;
                return Err((
                    StatusCode::CONFLICT,
                    "master_no_window",
                    "主控窗口已关闭，无法启动键鼠同步".to_string(),
                ));
            }
            let mut kept = Vec::with_capacity(slaves.len());
            let mut stopped_during_init = Vec::new();
            for sl in slaves {
                if runtime.is_running(&sl.profile_id) {
                    kept.push(sl);
                } else {
                    newly_skipped.push(sl.profile_id.clone());
                    stopped_during_init.push(sl);
                }
            }
            slaves = kept;
            if !stopped_during_init.is_empty() {
                shutdown_slaves(stopped_during_init).await;
            }
            if slaves.is_empty() {
                return Err((
                    StatusCode::CONFLICT,
                    "no_running_slaves",
                    "All requested slave profiles stopped while starting sync".to_string(),
                ));
            }
        }

        #[cfg(windows)]
        let (hook_thread, hook_shared, consumer_task) = if capture_hooks {
            let (ht, hshared, mut hook_rx) =
                match win_hook::HookThreadHandle::spawn(master_hwnd, options) {
                    Ok(triple) => triple,
                    Err(e) => {
                        shutdown_slaves(slaves).await;
                        return Err((
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "hook_install_failed",
                            format!("{e:#}"),
                        ));
                    }
                };
            let mgr = self.clone();
            let master_proto = master_endpoint.protocol.clone();
            let vp_gen = self.viewport_gen.clone();
            let ct = tokio::spawn(async move {
                let mut cached_rect: Option<(Instant, u64, ContentRect)> = None;
                let mut held_buttons: u32 = 0;
                let mut last_norm_pos: (f64, f64) = (0.5, 0.5);
                let mut clicks = ClickTracker::default();
                let mut held_vks: HashMap<u32, (String, String, u32)> = HashMap::new();

                let release_held = |mgr: &SyncManager,
                                    held_vks: &mut HashMap<u32, (String, String, u32)>,
                                    held_buttons: &mut u32,
                                    pos: (f64, f64)| {
                    for ev in win_hook::drain_held_key_ups(held_vks) {
                        let _ = mgr.enqueue_event(ev);
                    }
                    if *held_buttons != 0 {
                        for btn in [
                            MouseButton::Left,
                            MouseButton::Right,
                            MouseButton::Middle,
                            MouseButton::Back,
                            MouseButton::Forward,
                        ] {
                            let bit = btn.mask_bit();
                            if (*held_buttons & bit) != 0 {
                                *held_buttons &= !bit;
                                let _ = mgr.enqueue_event(SyncInputEvent::MouseUp {
                                    rx: pos.0,
                                    ry: pos.1,
                                    button: btn,
                                    buttons: *held_buttons,
                                    click_count: 1,
                                    modifiers: 0,
                                });
                            }
                        }
                    }
                };

                while let Some(raw) = hook_rx.recv().await {
                    match raw {
                        win_hook::RawHookEvent::Hotkey(EmergencyHotkey::Stop) => {
                            // Release Ctrl/Alt/Shift (and any held mouse drag) on slaves before stopping.
                            release_held(&mgr, &mut held_vks, &mut held_buttons, last_norm_pos);
                            let m = mgr.clone();
                            tokio::spawn(async move {
                                // Brief yield so queued synthetic KeyUps reach slave sockets before shutdown.
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let _ = m.stop("hotkey_stop").await;
                            });
                            break;
                        }
                        win_hook::RawHookEvent::Hotkey(EmergencyHotkey::TogglePause) => {
                            let will_pause = {
                                let g = mgr.session.lock().unwrap();
                                g.as_ref()
                                    .is_some_and(|s| !s.paused.load(Ordering::Acquire))
                            };
                            if will_pause {
                                release_held(&mgr, &mut held_vks, &mut held_buttons, last_norm_pos);
                            }
                            let _ = mgr.set_paused_inner(None);
                        }
                        win_hook::RawHookEvent::Mouse {
                            msg,
                            x,
                            y,
                            mouse_data,
                            time,
                            modifiers,
                        } => {
                            let now = Instant::now();
                            let gen = vp_gen.load(Ordering::Relaxed);
                            let content_opt = match cached_rect {
                                Some((ts, g, rect))
                                    if g == gen && now.duration_since(ts) < MASTER_RECT_CACHE_TTL =>
                                {
                                    Some(rect)
                                }
                                _ => {
                                    let r = windows_mgr::get_content_screen_rect(
                                        master_hwnd,
                                        &master_proto,
                                        None,
                                    );
                                    if let Some(rect) = r {
                                        cached_rect = Some((now, gen, rect));
                                    }
                                    r
                                }
                            };
                            let Some(content) = content_opt else {
                                continue;
                            };
                            if let Some(ev) = win_hook::decode_mouse_event(
                                msg,
                                x,
                                y,
                                mouse_data,
                                time,
                                modifiers,
                                content,
                                &mut held_buttons,
                                &mut clicks,
                            ) {
                                match &ev {
                                    SyncInputEvent::MouseDown { rx, ry, .. }
                                    | SyncInputEvent::MouseUp { rx, ry, .. }
                                    | SyncInputEvent::MouseMove { rx, ry, .. } => {
                                        last_norm_pos = (*rx, *ry);
                                    }
                                    _ => {}
                                }
                                let _ = mgr.enqueue_event(ev);
                            }
                        }
                        win_hook::RawHookEvent::Key {
                            vk,
                            scan,
                            extended,
                            is_down,
                            modifiers,
                            caps_on,
                            num_on,
                        } => {
                            let shift = (modifiers & MOD_SHIFT) != 0;
                            let (mut key, code, location) = vk_to_w3c(vk, extended, shift);
                            if is_down {
                                let (text, unmod) = win_hook::translate_vk_text(
                                    vk,
                                    scan,
                                    modifiers,
                                    master_thread_id,
                                    caps_on,
                                    num_on,
                                );
                                if let Some(ref t) = text {
                                    if key == "Unidentified"
                                        || (key.len() == 1 && !t.chars().any(char::is_control))
                                    {
                                        key = t.clone();
                                    }
                                }
                                let repeat = held_vks
                                    .insert(vk, (key.clone(), code.clone(), location))
                                    .is_some();
                                let commands = cdp_shortcut_commands(modifiers, &key, &code);
                                let _ = mgr.enqueue_event(SyncInputEvent::KeyDown {
                                    key,
                                    code,
                                    key_code: vk,
                                    text,
                                    unmodified_text: unmod,
                                    modifiers,
                                    repeat,
                                    location,
                                    commands,
                                });
                            } else {
                                held_vks.remove(&vk);
                                let _ = mgr.enqueue_event(SyncInputEvent::KeyUp {
                                    key,
                                    code,
                                    key_code: vk,
                                    modifiers,
                                    location,
                                });
                            }
                        }
                    }
                }
            });
            (Some(ht), Some(hshared), Some(ct))
        } else {
            let _ = master_thread_id;
            (None, None, None)
        };
        #[cfg(not(windows))]
        let consumer_task: Option<tokio::task::JoinHandle<()>> = {
            let _ = (master_thread_id, capture_hooks);
            None
        };

        let master_nav = if options.navigation {
            Some(spawn_master_nav_listener(
                master_endpoint.clone(),
                runtime.clone(),
                self.clone(),
            ))
        } else {
            None
        };

        let session_id = format!("s-{}", &Uuid::new_v4().simple().to_string()[..16]);
        let watchdog_task = if master_endpoint.verify_owner {
            let mgr = self.clone();
            let rt = runtime.clone();
            let mid = master_endpoint.profile_id.clone();
            let sid_expected = session_id.clone();
            Some(tokio::spawn(async move {
                let mut interval = tokio::time::interval(WATCHDOG_INTERVAL);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let still_same = {
                        let guard = mgr.session.lock().unwrap();
                        guard
                            .as_ref()
                            .is_some_and(|s| s.session_id == sid_expected)
                    };
                    if !still_same {
                        break;
                    }
                    let alive = rt.is_running(&mid)
                        && (!capture_hooks || windows_mgr::is_window_valid(master_hwnd));
                    if !alive {
                        // W2-B2: Spawn off-task so `stop_locked` never aborts its own running task.
                        tokio::spawn(async move {
                            let _ = mgr.stop("master_closed").await;
                        });
                        break;
                    }
                }
            }))
        } else {
            None
        };

        let active = ActiveSession {
            session_id,
            master_id: master_endpoint.profile_id.clone(),
            master_protocol: master_endpoint.protocol.clone(),
            master_endpoint,
            master_hwnd,
            capture_hooks,
            started_at: Utc::now().to_rfc3339(),
            paused: paused_arc,
            options: options_arc,
            stats: stats_arc,
            slaves,
            #[cfg(windows)]
            hook_thread,
            #[cfg(windows)]
            hook_shared,
            consumer_task,
            watchdog_task,
            master_nav,
        };
        *self.last_stop_reason.lock().unwrap() = None;
        *self.last_options.lock().unwrap() = options;
        *self.session.lock().unwrap() = Some(active);
        self.active_flag.store(true, Ordering::Release);
        Ok(newly_skipped)
    }

    async fn run_broadcast_navigate(
        &self,
        runtime: &BrowserRuntimeManager,
        url: &str,
        profile_ids: Vec<String>,
    ) -> Vec<BroadcastItemResult> {
        let mut futures = Vec::with_capacity(profile_ids.len());
        for pid in profile_ids {
            let (slave_tx, master_nav_tx, snap_opt) = {
                let guard = self.session.lock().unwrap();
                let slave_tx = guard.as_ref().and_then(|s| {
                    s.slaves
                        .iter()
                        .find(|sl| sl.profile_id == pid)
                        .map(|sl| sl.tx.clone())
                });
                let master_nav_tx = guard.as_ref().and_then(|s| {
                    if s.master_id == pid {
                        s.master_nav.as_ref().map(|m| m.tx.clone())
                    } else {
                        None
                    }
                });
                let mock_master = guard.as_ref().and_then(|s| {
                    if s.master_id == pid && !s.master_endpoint.verify_owner {
                        Some(s.master_endpoint.clone())
                    } else {
                        None
                    }
                });
                (slave_tx, master_nav_tx, mock_master)
            };
            let rt = runtime.clone();
            let u = url.to_string();
            futures.push(async move {
                if let Some(tx) = slave_tx {
                    let (rtx, rrx) = oneshot::channel();
                    if tx
                        .send_timeout(
                            SlaveCommand::Navigate {
                                url: u,
                                reply: Some(rtx),
                            },
                            RPC_TIMEOUT,
                        )
                        .await
                        .is_err()
                    {
                        return BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some("slave queue closed".to_string()),
                        };
                    }
                    return match tokio::time::timeout(RPC_TIMEOUT + Duration::from_secs(2), rrx).await
                    {
                        Ok(Ok(Ok(()))) => BroadcastItemResult {
                            profile_id: pid,
                            ok: true,
                            error: None,
                        },
                        Ok(Ok(Err(e))) => BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some(e),
                        },
                        _ => BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some("navigate timed out".to_string()),
                        },
                    };
                }
                if let Some(mtx) = master_nav_tx {
                    let (rtx, rrx) = oneshot::channel();
                    match mtx
                        .send_timeout(
                            MasterNavCmd::Navigate {
                                url: u.clone(),
                                reply: rtx,
                            },
                            RPC_TIMEOUT,
                        )
                        .await
                    {
                        Ok(()) => {
                            match tokio::time::timeout(RPC_TIMEOUT + Duration::from_secs(2), rrx)
                                .await
                            {
                                Ok(Ok(res)) => {
                                    return BroadcastItemResult {
                                        profile_id: pid,
                                        ok: res.is_ok(),
                                        error: res.err(),
                                    };
                                }
                                Err(_) => {
                                    return BroadcastItemResult {
                                        profile_id: pid,
                                        ok: false,
                                        error: Some("navigate timed out".to_string()),
                                    };
                                }
                                Ok(Err(_)) => {
                                    // Master nav listener exited; fall through to one-shot WS.
                                }
                            }
                        }
                        Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                            return BroadcastItemResult {
                                profile_id: pid,
                                ok: false,
                                error: Some("navigate queue timed out".to_string()),
                            };
                        }
                        Err(mpsc::error::SendTimeoutError::Closed(_)) => {}
                    }
                }
                let ep = match snap_opt {
                    Some(e) => e,
                    None => match rt.get_running_snapshot(&pid) {
                        Some(s) => TargetEndpoint::from_snapshot(s),
                        None => {
                            return BroadcastItemResult {
                                profile_id: pid,
                                ok: false,
                                error: Some("not_running".to_string()),
                            }
                        }
                    },
                };
                match ProtocolConn::connect(&ep, &rt).await {
                    Ok(mut c) => {
                        let r = c.navigate(&u).await;
                        c.close().await;
                        BroadcastItemResult {
                            profile_id: pid,
                            ok: r.is_ok(),
                            error: r.err().map(|e| format!("{e:#}")),
                        }
                    }
                    Err(e) => BroadcastItemResult {
                        profile_id: pid,
                        ok: false,
                        error: Some(format!("{e:#}")),
                    },
                }
            });
        }
        join_all(futures).await
    }

    async fn run_broadcast_tab(
        &self,
        runtime: &BrowserRuntimeManager,
        op: TabOp,
        profile_ids: Vec<String>,
    ) -> Vec<BroadcastItemResult> {
        let mut futures = Vec::with_capacity(profile_ids.len());
        for pid in profile_ids {
            let (slave_tx, master_nav_tx, mock_master) = {
                let guard = self.session.lock().unwrap();
                let slave_tx = guard.as_ref().and_then(|s| {
                    s.slaves
                        .iter()
                        .find(|sl| sl.profile_id == pid)
                        .map(|sl| sl.tx.clone())
                });
                let master_nav_tx = guard.as_ref().and_then(|s| {
                    if s.master_id == pid {
                        s.master_nav.as_ref().map(|m| m.tx.clone())
                    } else {
                        None
                    }
                });
                let mock_master = guard.as_ref().and_then(|s| {
                    if s.master_id == pid && !s.master_endpoint.verify_owner {
                        Some(s.master_endpoint.clone())
                    } else {
                        None
                    }
                });
                (slave_tx, master_nav_tx, mock_master)
            };
            let rt = runtime.clone();
            let op_c = op.clone();
            futures.push(async move {
                if let Some(tx) = slave_tx {
                    let (rtx, rrx) = oneshot::channel();
                    if tx
                        .send_timeout(SlaveCommand::Tab { op: op_c, reply: rtx }, RPC_TIMEOUT)
                        .await
                        .is_err()
                    {
                        return BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some("slave queue closed".to_string()),
                        };
                    }
                    return match tokio::time::timeout(Duration::from_secs(10), rrx).await {
                        Ok(Ok(Ok(()))) => BroadcastItemResult {
                            profile_id: pid,
                            ok: true,
                            error: None,
                        },
                        Ok(Ok(Err(e))) => BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some(e),
                        },
                        _ => BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some("tab action timed out".to_string()),
                        },
                    };
                }
                if let Some(mtx) = master_nav_tx {
                    let (rtx, rrx) = oneshot::channel();
                    match mtx
                        .send_timeout(
                            MasterNavCmd::Tab {
                                op: op_c.clone(),
                                reply: rtx,
                            },
                            RPC_TIMEOUT,
                        )
                        .await
                    {
                        Ok(()) => match tokio::time::timeout(Duration::from_secs(10), rrx).await {
                            Ok(Ok(res)) => {
                                return BroadcastItemResult {
                                    profile_id: pid,
                                    ok: res.is_ok(),
                                    error: res.err(),
                                };
                            }
                            Err(_) => {
                                return BroadcastItemResult {
                                    profile_id: pid,
                                    ok: false,
                                    error: Some("tab action timed out".to_string()),
                                };
                            }
                            Ok(Err(_)) => {}
                        },
                        Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                            return BroadcastItemResult {
                                profile_id: pid,
                                ok: false,
                                error: Some("tab queue timed out".to_string()),
                            };
                        }
                        Err(mpsc::error::SendTimeoutError::Closed(_)) => {}
                    }
                }
                let ep = match mock_master {
                    Some(e) => e,
                    None => match rt.get_running_snapshot(&pid) {
                        Some(s) => TargetEndpoint::from_snapshot(s),
                        None => {
                            return BroadcastItemResult {
                                profile_id: pid,
                                ok: false,
                                error: Some("not_running".to_string()),
                            }
                        }
                    },
                };
                match ProtocolConn::connect(&ep, &rt).await {
                    Ok(mut c) => {
                        let r = c.tab_op(&op_c, &ep, &rt).await;
                        c.close().await;
                        BroadcastItemResult {
                            profile_id: pid,
                            ok: r.is_ok(),
                            error: r.err().map(|e| format!("{e:#}")),
                        }
                    }
                    Err(e) => BroadcastItemResult {
                        profile_id: pid,
                        ok: false,
                        error: Some(format!("{e:#}")),
                    },
                }
            });
        }
        join_all(futures).await
    }

    async fn run_broadcast_text(
        &self,
        runtime: &BrowserRuntimeManager,
        text: &str,
        profile_ids: Vec<String>,
    ) -> Vec<BroadcastItemResult> {
        let mut futures = Vec::with_capacity(profile_ids.len());
        for pid in profile_ids {
            let (slave_tx, master_nav_tx, mock_master) = {
                let guard = self.session.lock().unwrap();
                let slave_tx = guard.as_ref().and_then(|s| {
                    s.slaves
                        .iter()
                        .find(|sl| sl.profile_id == pid)
                        .map(|sl| sl.tx.clone())
                });
                let master_nav_tx = guard.as_ref().and_then(|s| {
                    if s.master_id == pid {
                        s.master_nav.as_ref().map(|m| m.tx.clone())
                    } else {
                        None
                    }
                });
                let mock_master = guard.as_ref().and_then(|s| {
                    if s.master_id == pid && !s.master_endpoint.verify_owner {
                        Some(s.master_endpoint.clone())
                    } else {
                        None
                    }
                });
                (slave_tx, master_nav_tx, mock_master)
            };
            let rt = runtime.clone();
            let txt = text.to_string();
            futures.push(async move {
                if let Some(tx) = slave_tx {
                    let (rtx, rrx) = oneshot::channel();
                    if tx
                        .send_timeout(
                            SlaveCommand::Input {
                                event: SyncInputEvent::InsertText { text: txt },
                                reply: Some(rtx),
                            },
                            DISPATCH_WAIT_TIMEOUT,
                        )
                        .await
                        .is_err()
                    {
                        return BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some("slave queue closed".to_string()),
                        };
                    }
                    return match tokio::time::timeout(DISPATCH_WAIT_TIMEOUT, rrx).await {
                        Ok(Ok(r)) => BroadcastItemResult {
                            profile_id: pid,
                            ok: r.ok,
                            error: r.error,
                        },
                        _ => BroadcastItemResult {
                            profile_id: pid,
                            ok: false,
                            error: Some("insertText timed out".to_string()),
                        },
                    };
                }
                if let Some(mtx) = master_nav_tx {
                    let (rtx, rrx) = oneshot::channel();
                    match mtx
                        .send_timeout(
                            MasterNavCmd::InsertText {
                                text: txt.clone(),
                                reply: rtx,
                            },
                            DISPATCH_WAIT_TIMEOUT,
                        )
                        .await
                    {
                        Ok(()) => {
                            match tokio::time::timeout(DISPATCH_WAIT_TIMEOUT, rrx).await {
                                Ok(Ok(res)) => {
                                    return BroadcastItemResult {
                                        profile_id: pid,
                                        ok: res.is_ok(),
                                        error: res.err(),
                                    };
                                }
                                Err(_) => {
                                    return BroadcastItemResult {
                                        profile_id: pid,
                                        ok: false,
                                        error: Some("insertText timed out".to_string()),
                                    };
                                }
                                Ok(Err(_)) => {}
                            }
                        }
                        Err(mpsc::error::SendTimeoutError::Timeout(_)) => {
                            return BroadcastItemResult {
                                profile_id: pid,
                                ok: false,
                                error: Some("insertText queue timed out".to_string()),
                            };
                        }
                        Err(mpsc::error::SendTimeoutError::Closed(_)) => {}
                    }
                }
                let ep = match mock_master {
                    Some(e) => e,
                    None => match rt.get_running_snapshot(&pid) {
                        Some(s) => TargetEndpoint::from_snapshot(s),
                        None => {
                            return BroadcastItemResult {
                                profile_id: pid,
                                ok: false,
                                error: Some("not_running".to_string()),
                            }
                        }
                    },
                };
                match ProtocolConn::connect(&ep, &rt).await {
                    Ok(mut c) => {
                        let mut dummy = JitterState::default();
                        let r = c
                            .dispatch_input(&SyncInputEvent::InsertText { text: txt }, 0, &mut dummy)
                            .await;
                        c.close().await;
                        BroadcastItemResult {
                            profile_id: pid,
                            ok: r.is_ok(),
                            error: r.err().map(|e| format!("{e:#}")),
                        }
                    }
                    Err(e) => BroadcastItemResult {
                        profile_id: pid,
                        ok: false,
                        error: Some(format!("{e:#}")),
                    },
                }
            });
        }
        join_all(futures).await
    }
}

impl Drop for SyncManager {
    fn drop(&mut self) {
        self.active_flag.store(false, Ordering::Release);
        if let Ok(mut guard) = self.session.lock() {
            if let Some(mut sess) = guard.take() {
                if let Some(wd) = sess.watchdog_task.take() {
                    wd.abort();
                }
                if let Some(ct) = sess.consumer_task.take() {
                    ct.abort();
                }
                if let Some(mn) = sess.master_nav.take() {
                    let _ = mn.tx.try_send(MasterNavCmd::Shutdown);
                    drop(mn.tx);
                    mn.task.abort();
                }
                for sl in sess.slaves.drain(..) {
                    let _ = sl.tx.try_send(SlaveCommand::Shutdown);
                    drop(sl.tx);
                    sl.task.abort();
                }
                #[cfg(windows)]
                {
                    if let Some(ref hs) = sess.hook_shared {
                        hs.signal_quit();
                    }
                    drop(sess.hook_thread.take());
                }
            }
        }
    }
}

async fn shutdown_master_nav(mn: MasterNavHandle) {
    let abort = mn.task.abort_handle();
    let _ = mn.tx.try_send(MasterNavCmd::Shutdown);
    drop(mn.tx);
    if tokio::time::timeout(Duration::from_millis(500), mn.task)
        .await
        .is_err()
    {
        abort.abort();
    }
}

async fn shutdown_slaves(slaves: Vec<SlaveHandle>) {
    let mut tasks = Vec::with_capacity(slaves.len());
    let mut aborts = Vec::with_capacity(slaves.len());
    for sl in slaves {
        let _ = sl.tx.try_send(SlaveCommand::Shutdown);
        drop(sl.tx);
        aborts.push(sl.task.abort_handle());
        tasks.push(sl.task);
    }
    if tokio::time::timeout(
        Duration::from_millis(800),
        join_all(tasks.into_iter().map(|t| async move {
            let _ = t.await;
        })),
    )
    .await
    .is_err()
    {
        for ah in aborts {
            ah.abort();
        }
    }
}

fn event_allowed(ev: &SyncInputEvent, opts: SyncOptions) -> bool {
    match ev {
        SyncInputEvent::MouseDown { .. } | SyncInputEvent::MouseUp { .. } => opts.mouse_click,
        SyncInputEvent::MouseMove { .. } => opts.mouse_move,
        SyncInputEvent::MouseWheel { .. } => opts.mouse_wheel,
        SyncInputEvent::KeyDown { .. }
        | SyncInputEvent::KeyUp { .. }
        | SyncInputEvent::InsertText { .. } => opts.keyboard,
    }
}

// ---------------------------------------------------------------------------
// Axum Router & HTTP Handlers
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub(crate) struct SyncRouteState {
    pub sync: Arc<SyncManager>,
    pub runtime: BrowserRuntimeManager,
}

impl FromRef<Arc<AppState>> for SyncRouteState {
    fn from_ref(st: &Arc<AppState>) -> Self {
        Self {
            sync: st.sync.clone(),
            runtime: st.runtime.clone(),
        }
    }
}

fn sync_routes<S>() -> Router<S>
where
    S: Clone + Send + Sync + 'static,
    SyncRouteState: FromRef<S>,
{
    let cap = DefaultBodyLimit::max(SYNC_BODY_LIMIT);
    Router::new()
        .route("/api/sync/status", get(handle_status))
        .route("/api/sync/start", post(handle_start).layer(cap.clone()))
        .route("/api/sync/stop", post(handle_stop).layer(cap.clone()))
        .route("/api/sync/pause", post(handle_pause).layer(cap.clone()))
        .route("/api/sync/options", patch(handle_options).layer(cap.clone()))
        // Compatibility alias for callers using `/api/sync/config`.
        .route(
            "/api/sync/config",
            post(handle_options).patch(handle_options).layer(cap.clone()),
        )
        .route(
            "/api/sync/dispatch",
            post(handle_dispatch).layer(cap.clone()),
        )
        .route("/api/sync/text", post(handle_text).layer(cap.clone()))
        .route(
            "/api/sync/navigate",
            post(handle_navigate).layer(cap.clone()),
        )
        .route("/api/sync/tab", post(handle_tab).layer(cap))
}

/// Mount `/api/sync/*` routes onto the main `AppState` router.
pub(crate) fn router() -> Router<Arc<AppState>> {
    sync_routes::<Arc<AppState>>()
}

/// Standalone `/api/sync/*` router usable in isolated unit tests without `AppState`.
#[allow(dead_code)]
pub(crate) fn router_with_state(sync: Arc<SyncManager>, runtime: BrowserRuntimeManager) -> Router {
    sync_routes::<SyncRouteState>().with_state(SyncRouteState { sync, runtime })
}

fn json_ok(val: Value) -> Response {
    no_store(Json(val).into_response())
}

fn json_code_err(status: StatusCode, code: &str, msg: impl ToString) -> Response {
    no_store((status, Json(json!({ "error": msg.to_string(), "code": code }))).into_response())
}

fn parse_json_obj<T: for<'de> Deserialize<'de>>(body: &Bytes, allow_empty: bool) -> Result<T, Response> {
    let val: Value = if allow_empty && (body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace())) {
        json!({})
    } else {
        serde_json::from_slice(body).map_err(|e| {
            json_code_err(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                format!("Invalid JSON body: {e}"),
            )
        })?
    };
    if !val.is_object() {
        return Err(json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "Request body must be a JSON object",
        ));
    }
    serde_json::from_value(val).map_err(|e| {
        json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            format!("Invalid request fields: {e}"),
        )
    })
}

fn canonicalize_id_list(
    raw: Vec<String>,
    exclude: Option<&str>,
    max_len: usize,
) -> Result<Vec<String>, Response> {
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    for item in raw {
        let Some(canon) = canonical_profile_id(&item) else {
            return Err(json_code_err(
                StatusCode::BAD_REQUEST,
                "invalid_profile_id",
                "Invalid profileId in list",
            ));
        };
        if exclude == Some(canon.as_str()) {
            continue;
        }
        if seen.insert(canon.clone()) {
            out.push(canon);
            if out.len() > max_len {
                return Err(json_code_err(
                    StatusCode::BAD_REQUEST,
                    "too_many_slaves",
                    format!("At most {max_len} profileIds allowed"),
                ));
            }
        }
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StartRequest {
    master_id: String,
    slave_ids: Vec<String>,
    capture_hooks: Option<bool>,
    options: Option<SyncOptionsPatch>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PauseRequest {
    paused: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct OptionsUpdateRequest {
    options: Option<SyncOptionsPatch>,
    slave_ids: Option<Vec<String>>,
    #[serde(flatten)]
    flat: SyncOptionsPatch,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DispatchRequest {
    #[serde(rename = "type")]
    ev_type: String,
    rx: Option<f64>,
    ry: Option<f64>,
    button: Option<MouseButton>,
    buttons: Option<u32>,
    click_count: Option<u32>,
    modifiers: Option<u32>,
    delta_x: Option<f64>,
    delta_y: Option<f64>,
    key: Option<String>,
    code: Option<String>,
    key_code: Option<u32>,
    text: Option<String>,
    unmodified_text: Option<String>,
    repeat: Option<bool>,
    location: Option<u32>,
    commands: Option<Vec<String>>,
    wait: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TextBroadcastRequest {
    text: String,
    profile_ids: Option<Vec<String>>,
    include_master: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NavigateBroadcastRequest {
    url: String,
    profile_ids: Option<Vec<String>>,
    include_master: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TabBroadcastRequest {
    action: String,
    url: Option<String>,
    index: Option<usize>,
    ignore_cache: Option<bool>,
    profile_ids: Option<Vec<String>>,
    include_master: Option<bool>,
}

async fn handle_status(State(st): State<SyncRouteState>) -> Response {
    json_ok(st.sync.status_json())
}

fn unpack_body(res: Result<Bytes, BytesRejection>) -> Result<Bytes, Response> {
    res.map_err(|rej| {
        let status = rej.status();
        let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
            "payload_too_large"
        } else {
            "invalid_body"
        };
        json_code_err(status, code, rej.body_text())
    })
}

async fn handle_start(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: StartRequest = match parse_json_obj(&body, false) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(master_id) = canonical_profile_id(&req.master_id) else {
        return json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_profile_id",
            "Invalid masterId",
        );
    };
    let slave_ids = match canonicalize_id_list(req.slave_ids, Some(&master_id), MAX_SLAVES) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if slave_ids.is_empty() {
        return json_code_err(
            StatusCode::BAD_REQUEST,
            "empty_slaves",
            "At least one slaveId (distinct from masterId) is required",
        );
    }

    let capture_hooks = req.capture_hooks.unwrap_or(cfg!(windows));
    if capture_hooks && !cfg!(windows) {
        return json_code_err(
            StatusCode::NOT_IMPLEMENTED,
            "hooks_unsupported",
            "Low-level OS input capture hooks are only supported on Windows",
        );
    }

    let Some(master_snap) = st.runtime.get_running_snapshot(&master_id) else {
        return json_code_err(
            StatusCode::CONFLICT,
            "master_not_running",
            "Master profile is not running",
        );
    };

    let (master_hwnd, master_thread_id) = if capture_hooks {
        if master_snap.headless {
            return json_code_err(
                StatusCode::CONFLICT,
                "master_no_window",
                "主控窗口无可见桌面窗口（可能为无头模式），请使用非无头窗口或关闭键鼠钩子仅用接口广播",
            );
        }
        let rt = st.runtime.clone();
        let mid = master_id.clone();
        match tokio::task::spawn_blocking(move || windows_mgr::find_primary_hwnd(&rt, &mid)).await {
            Ok(Some(resolved)) => (resolved.hwnd, resolved.thread_id),
            _ => {
                return json_code_err(
                    StatusCode::CONFLICT,
                    "master_no_window",
                    "主控窗口无可见桌面窗口（可能为无头模式），请使用非无头窗口或关闭键鼠钩子仅用接口广播",
                );
            }
        }
    } else if !master_snap.headless {
        let rt = st.runtime.clone();
        let mid = master_id.clone();
        match tokio::task::spawn_blocking(move || windows_mgr::find_primary_hwnd(&rt, &mid)).await {
            Ok(Some(resolved)) => (resolved.hwnd, resolved.thread_id),
            _ => (0, 0),
        }
    } else {
        (0, 0)
    };

    let mut live_slaves: Vec<TargetEndpoint> = Vec::with_capacity(slave_ids.len());
    let mut skipped_slaves: Vec<Value> = Vec::new();
    for sid in slave_ids {
        match st.runtime.get_running_snapshot(&sid) {
            Some(snap) => live_slaves.push(TargetEndpoint::from_snapshot(snap)),
            None => skipped_slaves.push(json!({
                "profileId": sid,
                "reason": "not_running",
            })),
        }
    }
    if live_slaves.is_empty() {
        return json_code_err(
            StatusCode::CONFLICT,
            "no_running_slaves",
            "None of the requested slave profiles are running",
        );
    }

    let options = match req.options {
        Some(p) => p.apply_to(SyncOptions::default()),
        None => SyncOptions::default(),
    };
    let master_ep = TargetEndpoint::from_snapshot(master_snap);
    let extra_skipped = match st
        .sync
        .start_internal(
            &st.runtime,
            master_ep,
            live_slaves,
            capture_hooks,
            master_hwnd,
            master_thread_id,
            options,
        )
        .await
    {
        Ok(s) => s,
        Err((status, code, msg)) => return json_code_err(status, code, msg),
    };
    for sid in extra_skipped {
        skipped_slaves.push(json!({
            "profileId": sid,
            "reason": "not_running",
        }));
    }

    let mut payload = st.sync.status_json();
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("skippedSlaves".to_string(), json!(skipped_slaves));
    }
    json_ok(payload)
}

async fn handle_stop(State(st): State<SyncRouteState>) -> Response {
    let was_active = st.sync.stop("api_stop").await;
    let status = st.sync.status_json();
    json_ok(json!({
        "stopped": true,
        "wasActive": was_active,
        "status": status,
    }))
}

async fn handle_pause(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: PauseRequest = match parse_json_obj(&body, true) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    match st.sync.set_paused_inner(req.paused) {
        Ok(status) => json_ok(status),
        Err(()) => json_code_err(
            StatusCode::CONFLICT,
            "sync_not_active",
            "No active sync session",
        ),
    }
}

async fn handle_options(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: OptionsUpdateRequest = match parse_json_obj(&body, false) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let _lock = st.sync.lifecycle_lock.lock().await;
    #[cfg(windows)]
    let (master_id, master_ep, prev_opts, hook_shared, options_arc, stats_arc, existing_ids) = {
        let guard = st.sync.session.lock().unwrap();
        let Some(ref s) = *guard else {
            return json_code_err(
                StatusCode::CONFLICT,
                "sync_not_active",
                "No active sync session",
            );
        };
        let opts = *s.options.lock().unwrap();
        let ids: Vec<String> = s.slaves.iter().map(|sl| sl.profile_id.clone()).collect();
        (
            s.master_id.clone(),
            s.master_endpoint.clone(),
            opts,
            s.hook_shared.clone(),
            s.options.clone(),
            s.stats.clone(),
            ids,
        )
    };
    #[cfg(not(windows))]
    let (master_id, master_ep, prev_opts, options_arc, stats_arc, existing_ids) = {
        let guard = st.sync.session.lock().unwrap();
        let Some(ref s) = *guard else {
            return json_code_err(
                StatusCode::CONFLICT,
                "sync_not_active",
                "No active sync session",
            );
        };
        let opts = *s.options.lock().unwrap();
        let ids: Vec<String> = s.slaves.iter().map(|sl| sl.profile_id.clone()).collect();
        (
            s.master_id.clone(),
            s.master_endpoint.clone(),
            opts,
            s.options.clone(),
            s.stats.clone(),
            ids,
        )
    };

    // Validate `slaveIds` BEFORE mutating `options_arc`, hook mask, or `master_nav`.
    let validated_slaves: Option<(Vec<String>, Vec<(String, RunningStatusSnapshot)>, Vec<Value>)> =
        if let Some(raw_slaves) = req.slave_ids {
            let desired = match canonicalize_id_list(raw_slaves, Some(&master_id), MAX_SLAVES) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if desired.is_empty() {
                return json_code_err(
                    StatusCode::BAD_REQUEST,
                    "empty_slaves",
                    "slaveIds cannot be empty while sync is active",
                );
            }
            let existing_set: HashSet<&str> = existing_ids.iter().map(String::as_str).collect();
            let mut keep_order = Vec::with_capacity(desired.len());
            let mut to_spawn = Vec::new();
            let mut skipped = Vec::new();
            for sid in desired {
                if existing_set.contains(sid.as_str()) {
                    keep_order.push(sid);
                } else if let Some(snap) = st.runtime.get_running_snapshot(&sid) {
                    keep_order.push(sid.clone());
                    to_spawn.push((sid, snap));
                } else {
                    skipped.push(json!({ "profileId": sid, "reason": "not_running" }));
                }
            }
            if keep_order.is_empty() {
                return json_code_err(
                    StatusCode::CONFLICT,
                    "no_running_slaves",
                    "None of the requested slave profiles are running",
                );
            }
            Some((keep_order, to_spawn, skipped))
        } else {
            None
        };

    let mut next_opts = req.flat.apply_to(prev_opts);
    if let Some(patch) = req.options {
        next_opts = patch.apply_to(next_opts);
    }
    *options_arc.lock().unwrap() = next_opts;
    *st.sync.last_options.lock().unwrap() = next_opts;
    #[cfg(windows)]
    if let Some(ref hs) = hook_shared {
        hs.set_options_mask(next_opts.hook_mask());
    }

    // Hot-toggle master navigation listener if `options.navigation` changed.
    let mut old_nav: Option<MasterNavHandle> = None;
    if prev_opts.navigation != next_opts.navigation {
        let mut guard = st.sync.session.lock().unwrap();
        if let Some(ref mut s) = *guard {
            if next_opts.navigation {
                if s.master_nav.is_none() {
                    s.master_nav = Some(spawn_master_nav_listener(
                        master_ep,
                        st.runtime.clone(),
                        st.sync.clone(),
                    ));
                }
            } else {
                old_nav = s.master_nav.take();
            }
        }
    }
    if let Some(mn) = old_nav {
        shutdown_master_nav(mn).await;
    }

    // Hot add/remove pre-validated slaves.
    let mut skipped_slaves: Option<Vec<Value>> = None;
    if let Some((keep_order, to_spawn, skipped)) = validated_slaves {
        let mut new_workers: HashMap<String, SlaveHandle> = HashMap::new();
        let mut ready_rxs = Vec::with_capacity(to_spawn.len());
        for (sid, snap) in to_spawn {
            let (h, rrx) = spawn_slave_worker(
                TargetEndpoint::from_snapshot(snap),
                st.runtime.clone(),
                options_arc.clone(),
                st.sync.viewport_gen.clone(),
                stats_arc.clone(),
            );
            new_workers.insert(sid, h);
            ready_rxs.push(rrx);
        }
        if !ready_rxs.is_empty() {
            let _ = tokio::time::timeout(
                INITIAL_CONNECT_WAIT,
                join_all(ready_rxs.into_iter().map(|r| async move {
                    let _ = r.await;
                })),
            )
            .await;
        }
        let removed: Vec<SlaveHandle> = {
            let mut guard = st.sync.session.lock().unwrap();
            if let Some(ref mut s) = *guard {
                let mut old_map: HashMap<String, SlaveHandle> = s
                    .slaves
                    .drain(..)
                    .map(|sl| (sl.profile_id.clone(), sl))
                    .collect();
                let mut next_list = Vec::with_capacity(keep_order.len());
                for id in keep_order {
                    if let Some(h) = old_map.remove(&id).or_else(|| new_workers.remove(&id)) {
                        next_list.push(h);
                    }
                }
                s.slaves = next_list;
                old_map.into_values().chain(new_workers.into_values()).collect()
            } else {
                new_workers.into_values().collect()
            }
        };
        if !removed.is_empty() {
            shutdown_slaves(removed).await;
        }
        skipped_slaves = Some(skipped);
    }

    let mut payload = st.sync.status_json();
    if let Some(sk) = skipped_slaves {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("skippedSlaves".to_string(), json!(sk));
        }
    }
    json_ok(payload)
}

fn require_finite_coord(val: Option<f64>, name: &str) -> Result<f64, Response> {
    let v = val.ok_or_else(|| {
        json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_coords",
            format!("Missing required coordinate '{name}'"),
        )
    })?;
    if !v.is_finite() {
        return Err(json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_coords",
            format!("Coordinate '{name}' must be finite"),
        ));
    }
    Ok(v.clamp(0.0, 1.0))
}

async fn handle_dispatch(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: DispatchRequest = match parse_json_obj(&body, false) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let wait = req.wait.unwrap_or(true);
    let modifiers = req.modifiers.unwrap_or(0) & 0x0F;

    let ev = match req.ev_type.as_str() {
        "mouseDown" => {
            let rx = match require_finite_coord(req.rx, "rx") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let ry = match require_finite_coord(req.ry, "ry") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let button = req.button.unwrap_or(MouseButton::Left);
            let buttons = req.buttons.unwrap_or_else(|| button.mask_bit());
            SyncInputEvent::MouseDown {
                rx,
                ry,
                button,
                buttons,
                click_count: req.click_count.unwrap_or(1).clamp(1, 3),
                modifiers,
            }
        }
        "mouseUp" => {
            let rx = match require_finite_coord(req.rx, "rx") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let ry = match require_finite_coord(req.ry, "ry") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let button = req.button.unwrap_or(MouseButton::Left);
            SyncInputEvent::MouseUp {
                rx,
                ry,
                button,
                buttons: req.buttons.unwrap_or(0),
                click_count: req.click_count.unwrap_or(1).clamp(1, 3),
                modifiers,
            }
        }
        "mouseMove" => {
            let rx = match require_finite_coord(req.rx, "rx") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let ry = match require_finite_coord(req.ry, "ry") {
                Ok(v) => v,
                Err(r) => return r,
            };
            SyncInputEvent::MouseMove {
                rx,
                ry,
                button: req.button.unwrap_or(MouseButton::None),
                buttons: req.buttons.unwrap_or(0),
                modifiers,
            }
        }
        "mouseWheel" => {
            let rx = match require_finite_coord(req.rx, "rx") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let ry = match require_finite_coord(req.ry, "ry") {
                Ok(v) => v,
                Err(r) => return r,
            };
            let dx = req.delta_x.unwrap_or(0.0);
            let dy = req.delta_y.unwrap_or(0.0);
            if !dx.is_finite() || !dy.is_finite() {
                return json_code_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_delta",
                    "deltaX and deltaY must be finite",
                );
            }
            SyncInputEvent::MouseWheel {
                rx,
                ry,
                delta_x: dx,
                delta_y: dy,
                modifiers,
            }
        }
        "keyDown" => {
            let key = req.key.unwrap_or_default();
            if key.is_empty() || key.len() > 64 {
                return json_code_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_key",
                    "keyDown requires a non-empty 'key' field",
                );
            }
            if let Some(ref t) = req.text {
                if t.len() > MAX_TEXT_BYTES {
                    return json_code_err(
                        StatusCode::BAD_REQUEST,
                        "text_too_large",
                        "text exceeds 16 KiB limit",
                    );
                }
            }
            let code = req.code.unwrap_or_default();
            SyncInputEvent::KeyDown {
                key,
                code,
                key_code: req.key_code.unwrap_or(0),
                text: req.text,
                unmodified_text: req.unmodified_text,
                modifiers,
                repeat: req.repeat.unwrap_or(false),
                location: req.location.unwrap_or(0).min(3),
                commands: req.commands.unwrap_or_default(),
            }
        }
        "keyUp" => {
            let key = req.key.unwrap_or_default();
            if key.is_empty() || key.len() > 64 {
                return json_code_err(
                    StatusCode::BAD_REQUEST,
                    "invalid_key",
                    "keyUp requires a non-empty 'key' field",
                );
            }
            SyncInputEvent::KeyUp {
                key,
                code: req.code.unwrap_or_default(),
                key_code: req.key_code.unwrap_or(0),
                modifiers,
                location: req.location.unwrap_or(0).min(3),
            }
        }
        "insertText" => {
            let text = req.text.unwrap_or_default();
            if text.len() > MAX_TEXT_BYTES {
                return json_code_err(
                    StatusCode::BAD_REQUEST,
                    "text_too_large",
                    "insertText payload exceeds 16 KiB limit",
                );
            }
            SyncInputEvent::InsertText { text }
        }
        _ => {
            return json_code_err(
                StatusCode::BAD_REQUEST,
                "invalid_event_type",
                "type must be mouseDown, mouseUp, mouseMove, mouseWheel, keyDown, keyUp, or insertText",
            );
        }
    };

    match st.sync.dispatch_event(ev, wait).await {
        Ok((paused, suppressed, results)) => {
            let dispatched = results.iter().filter(|r| r.ok).count();
            json_ok(json!({
                "ok": true,
                "paused": paused,
                "suppressed": suppressed,
                "dispatched": dispatched,
                "results": results,
            }))
        }
        Err((status, code, msg)) => json_code_err(status, code, msg),
    }
}

fn resolve_broadcast_targets(
    sync: &SyncManager,
    explicit: Option<Vec<String>>,
    include_master_default: bool,
    include_master_override: Option<bool>,
) -> Result<Vec<String>, Response> {
    if let Some(raw) = explicit {
        let ids = canonicalize_id_list(raw, None, MAX_SLAVES + 1)?;
        if ids.is_empty() {
            return Err(json_code_err(
                StatusCode::BAD_REQUEST,
                "empty_targets",
                "profileIds cannot be empty",
            ));
        }
        return Ok(ids);
    }
    let include_master = include_master_override.unwrap_or(include_master_default);
    let guard = sync.session.lock().unwrap();
    let Some(ref s) = *guard else {
        return Err(json_code_err(
            StatusCode::CONFLICT,
            "sync_not_active",
            "No active sync session (pass explicit profileIds for one-shot broadcast)",
        ));
    };
    let mut ids = Vec::with_capacity(s.slaves.len() + usize::from(include_master));
    if include_master {
        ids.push(s.master_id.clone());
    }
    for sl in &s.slaves {
        ids.push(sl.profile_id.clone());
    }
    Ok(ids)
}

async fn handle_text(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: TextBroadcastRequest = match parse_json_obj(&body, false) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.text.len() > MAX_TEXT_BYTES {
        return json_code_err(
            StatusCode::BAD_REQUEST,
            "text_too_large",
            "text payload exceeds 16 KiB limit",
        );
    }
    let targets = match resolve_broadcast_targets(&st.sync, req.profile_ids, false, req.include_master) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let results = st.sync.run_broadcast_text(&st.runtime, &req.text, targets).await;
    json_ok(json!({
        "ok": true,
        "results": results,
    }))
}

async fn handle_navigate(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: NavigateBroadcastRequest = match parse_json_obj(&body, false) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let Some(norm_url) = normalize_startup_url(&req.url).filter(|u| is_safe_startup_url(u)) else {
        return json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_url",
            "Only http://, https://, about:blank, or bare domain URLs are allowed",
        );
    };
    let targets = match resolve_broadcast_targets(&st.sync, req.profile_ids, true, req.include_master) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let results = st
        .sync
        .run_broadcast_navigate(&st.runtime, &norm_url, targets)
        .await;
    json_ok(json!({
        "ok": true,
        "url": norm_url,
        "results": results,
    }))
}

async fn handle_tab(
    State(st): State<SyncRouteState>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match unpack_body(body) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let req: TabBroadcastRequest = match parse_json_obj(&body, false) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let op = match req.action.as_str() {
        "new" => {
            let url = match req.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                None => "about:blank".to_string(),
                Some(raw) => match normalize_startup_url(raw).filter(|u| is_safe_startup_url(u)) {
                    Some(u) => u,
                    None => {
                        return json_code_err(
                            StatusCode::BAD_REQUEST,
                            "invalid_url",
                            "Only http://, https://, about:blank, or bare domain URLs are allowed",
                        );
                    }
                },
            };
            TabOp::New { url }
        }
        "close" => TabOp::Close,
        "back" => TabOp::Back,
        "forward" => TabOp::Forward,
        "reload" => TabOp::Reload {
            ignore_cache: req.ignore_cache.unwrap_or(false),
        },
        "activate" => TabOp::Activate {
            index: req.index.unwrap_or(0),
        },
        _ => {
            return json_code_err(
                StatusCode::BAD_REQUEST,
                "invalid_action",
                "action must be new, close, back, forward, reload, or activate",
            );
        }
    };
    let targets = match resolve_broadcast_targets(&st.sync, req.profile_ids, true, req.include_master) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let action_name = op.as_str();
    let results = st.sync.run_broadcast_tab(&st.runtime, op, targets).await;
    json_ok(json!({
        "ok": true,
        "action": action_name,
        "results": results,
    }))
}

// ---------------------------------------------------------------------------
// Unit Tests (Pure Math + Live Mock CDP & Juggler Loopback WebSocket Servers)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use tokio::net::TcpListener;
    use tower_service::Service;

    #[test]
    fn cdp_to_juggler_modifier_swap_is_exact() {
        assert_eq!(cdp_to_juggler_modifiers(0), 0);
        assert_eq!(cdp_to_juggler_modifiers(MOD_ALT), 1);
        assert_eq!(cdp_to_juggler_modifiers(MOD_CTRL), 2);
        assert_eq!(cdp_to_juggler_modifiers(MOD_META), 8);
        assert_eq!(cdp_to_juggler_modifiers(MOD_SHIFT), 4);
        assert_eq!(cdp_to_juggler_modifiers(MOD_CTRL | MOD_SHIFT), 2 | 4);
        assert_eq!(cdp_to_juggler_modifiers(MOD_ALT | MOD_META), 1 | 8);
        assert_eq!(
            cdp_to_juggler_modifiers(MOD_ALT | MOD_CTRL | MOD_META | MOD_SHIFT),
            15
        );
    }

    #[test]
    fn coordinate_normalization_and_scaling_drop_chrome_clicks() {
        let content = ContentRect {
            x: 100,
            y: 180,
            width: 800,
            height: 600,
            dpi: 96,
        };
        // Tab bar / omnibox above content rect -> dropped!
        assert_eq!(normalize_screen_point(200, 120, content), None);
        assert_eq!(normalize_screen_point(200, 179, content), None);
        // Outside right/bottom edge -> dropped!
        assert_eq!(normalize_screen_point(900, 300, content), None);
        assert_eq!(normalize_screen_point(500, 780, content), None);
        // Inside center -> (0.5, 0.5)
        assert_eq!(normalize_screen_point(500, 480, content), Some((0.5, 0.5)));

        // Scale to mismatched slave viewport
        assert_eq!(scale_normalized_coords(0.5, 0.5, 956.0, 940.0), (478.0, 470.0));
        // Edge clamping
        assert_eq!(scale_normalized_coords(-0.5, 1.5, 800.0, 600.0), (0.0, 599.0));
        assert_eq!(scale_normalized_coords(1.0, 1.0, 800.0, 600.0), (799.0, 599.0));
    }

    #[test]
    fn jitter_bounds_and_paired_mousedown_mouseup_identity() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut js = JitterState::default();
        for _ in 0..200 {
            let (dx, dy) = JitterState::sample_offset(12, &mut rng);
            assert!((-12.0..=12.0).contains(&dx));
            assert!((-12.0..=12.0).contains(&dy));

            // Extreme clamp on jitter_px > 12
            let (cx, cy) = JitterState::sample_offset(99, &mut rng);
            assert!((-12.0..=12.0).contains(&cx));
            assert!((-12.0..=12.0).contains(&cy));

            // Paired mousedown -> drag -> mouseup uses exact same offset
            let down = js.on_mouse_down(MouseButton::Left, 400.0, 300.0, 800.0, 600.0, 10, &mut rng);
            let drag = js.on_mouse_move(1, 400.0, 300.0, 800.0, 600.0, 10, &mut rng);
            let up = js.on_mouse_up(MouseButton::Left, 400.0, 300.0, 800.0, 600.0);
            assert_eq!(down, drag);
            assert_eq!(down, up);
            assert!((down.0 - 400.0).abs() <= 10.0);
            assert!((down.1 - 300.0).abs() <= 10.0);
        }
        // Corner clamping
        let corner = js.on_mouse_down(MouseButton::Left, 0.0, 599.0, 800.0, 600.0, 12, &mut rng);
        assert!(corner.0 >= 0.0 && corner.0 <= 799.0);
        assert!(corner.1 >= 0.0 && corner.1 <= 599.0);
    }

    #[test]
    fn vk_mapping_and_cdp_shortcut_commands() {
        assert_eq!(vk_to_w3c(0x41, false, false), ("a".into(), "KeyA".into(), 0));
        assert_eq!(vk_to_w3c(0x41, false, true), ("A".into(), "KeyA".into(), 0));
        assert_eq!(vk_to_w3c(0x0D, false, false), ("Enter".into(), "Enter".into(), 0));
        assert_eq!(vk_to_w3c(0x0D, true, false), ("Enter".into(), "NumpadEnter".into(), 3));
        assert_eq!(vk_to_w3c(0xA0, false, true), ("Shift".into(), "ShiftLeft".into(), 1));
        assert_eq!(vk_to_w3c(0xA1, false, true), ("Shift".into(), "ShiftRight".into(), 2));
        assert_eq!(vk_to_w3c(0x25, true, false), ("ArrowLeft".into(), "ArrowLeft".into(), 0));
        assert_eq!(vk_to_w3c(0x25, false, false), ("ArrowLeft".into(), "Numpad4".into(), 3));
        assert_eq!(vk_to_w3c(0x70, false, false), ("F1".into(), "F1".into(), 0));
        assert_eq!(vk_to_w3c(0x87, false, false), ("F24".into(), "F24".into(), 0));

        assert_eq!(cdp_shortcut_commands(MOD_CTRL, "a", "KeyA"), vec!["selectAll"]);
        assert_eq!(cdp_shortcut_commands(MOD_CTRL, "c", "KeyC"), vec!["copy"]);
        assert_eq!(cdp_shortcut_commands(MOD_CTRL, "v", "KeyV"), vec!["paste"]);
        assert_eq!(cdp_shortcut_commands(MOD_CTRL, "x", "KeyX"), vec!["cut"]);
        assert_eq!(cdp_shortcut_commands(MOD_CTRL, "z", "KeyZ"), vec!["undo"]);
        assert_eq!(cdp_shortcut_commands(MOD_CTRL | MOD_SHIFT, "Z", "KeyZ"), vec!["redo"]);
        assert_eq!(cdp_shortcut_commands(MOD_CTRL, "y", "KeyY"), vec!["redo"]);
        assert!(cdp_shortcut_commands(MOD_CTRL | MOD_ALT, "c", "KeyC").is_empty());
        assert!(cdp_shortcut_commands(0, "c", "KeyC").is_empty());
    }

    #[test]
    fn emergency_hotkeys_require_ctrl_alt_shift_and_ignore_esc() {
        assert_eq!(
            classify_emergency_hotkey(0x53, true, true, true, true),
            Some(EmergencyHotkey::Stop)
        );
        assert_eq!(
            classify_emergency_hotkey(0x50, true, true, true, true),
            Some(EmergencyHotkey::TogglePause)
        );
        // Key up ignored
        assert_eq!(classify_emergency_hotkey(0x53, false, true, true, true), None);
        // Missing modifier ignored
        assert_eq!(classify_emergency_hotkey(0x53, true, true, false, true), None);
        // Bare Esc deliberately ignored
        assert_eq!(classify_emergency_hotkey(0x1B, true, false, false, false), None);
        assert_eq!(classify_emergency_hotkey(0x1B, true, true, true, true), None);
    }

    #[test]
    fn click_tracker_counts_single_double_triple() {
        let mut ct = ClickTracker::default();
        assert_eq!(ct.register_down(MouseButton::Left, 100, 100, 1000), 1);
        assert_eq!(ct.register_down(MouseButton::Left, 102, 101, 1200), 2);
        assert_eq!(ct.register_down(MouseButton::Left, 101, 100, 1400), 3);
        assert_eq!(ct.register_down(MouseButton::Left, 101, 100, 1500), 1);
        // Distance reset
        assert_eq!(ct.register_down(MouseButton::Left, 120, 100, 1600), 1);
        // Timeout reset
        assert_eq!(ct.register_down(MouseButton::Left, 120, 100, 2300), 1);
        // Different button reset
        assert_eq!(ct.register_down(MouseButton::Right, 120, 100, 2350), 1);
    }

    async fn spawn_mock_cdp_server(vp: (f64, f64)) -> (String, Arc<StdMutex<Vec<Value>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let log_c = log.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let log_s = log_c.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let mut target_seq = 1u64;
                    while let Some(Ok(msg)) = ws.next().await {
                        let TungMsg::Text(txt) = msg else { continue };
                        let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        log_s.lock().unwrap().push(val.clone());
                        let id = val.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = val.get("method").and_then(Value::as_str).unwrap_or("");
                        let result = match method {
                            "Target.getTargets" => json!({
                                "targetInfos": [
                                    { "targetId": "t-1", "type": "page", "url": "https://example.com" },
                                    { "targetId": "t-2", "type": "page", "url": "about:blank" }
                                ]
                            }),
                            "Target.attachToTarget" => {
                                let tid = val.pointer("/params/targetId").and_then(Value::as_str).unwrap_or("t-1");
                                json!({ "sessionId": format!("sid-{tid}") })
                            }
                            "Target.createTarget" => {
                                target_seq += 1;
                                json!({ "targetId": format!("t-new-{target_seq}") })
                            }
                            "Page.getLayoutMetrics" => json!({
                                "cssLayoutViewport": { "clientWidth": vp.0, "clientHeight": vp.1 }
                            }),
                            "Page.getNavigationHistory" => json!({
                                "currentIndex": 1,
                                "entries": [
                                    { "id": 10, "url": "https://a.example" },
                                    { "id": 11, "url": "https://b.example" },
                                    { "id": 12, "url": "https://c.example" }
                                ]
                            }),
                            _ => json!({}),
                        };
                        let resp = json!({ "id": id, "result": result });
                        if ws.send(TungMsg::Text(resp.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        (format!("ws://{addr}/devtools/browser/mock"), log)
    }

    async fn spawn_mock_juggler_server() -> (String, Arc<StdMutex<Vec<Value>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let log: Arc<StdMutex<Vec<Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let log_c = log.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let log_s = log_c.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await else {
                        return;
                    };
                    let mut seq = 1u64;
                    while let Some(Ok(msg)) = ws.next().await {
                        let TungMsg::Text(txt) = msg else { continue };
                        let Ok(val) = serde_json::from_str::<Value>(&txt) else {
                            continue;
                        };
                        log_s.lock().unwrap().push(val.clone());
                        let id = val.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = val.get("method").and_then(Value::as_str).unwrap_or("");
                        match method {
                            "Browser.enable" => {
                                let _ = ws
                                    .send(TungMsg::Text(
                                        json!({
                                            "method": "Browser.attachedToTarget",
                                            "params": {
                                                "sessionId": "jsid-1",
                                                "targetInfo": { "targetId": "jt-1", "type": "page" }
                                            }
                                        })
                                        .to_string()
                                        .into(),
                                    ))
                                    .await;
                                let _ = ws
                                    .send(TungMsg::Text(
                                        json!({
                                            "sessionId": "jsid-1",
                                            "method": "Page.frameAttached",
                                            "params": { "frameId": "jf-1", "parentFrameId": Value::Null }
                                        })
                                        .to_string()
                                        .into(),
                                    ))
                                    .await;
                                let _ = ws
                                    .send(TungMsg::Text(json!({ "id": id, "result": {} }).to_string().into()))
                                    .await;
                            }
                            "Browser.newPage" => {
                                seq += 1;
                                let tid = format!("jt-{seq}");
                                let sid = format!("jsid-{seq}");
                                let fid = format!("jf-{seq}");
                                let _ = ws
                                    .send(TungMsg::Text(
                                        json!({
                                            "method": "Browser.attachedToTarget",
                                            "params": {
                                                "sessionId": sid,
                                                "targetInfo": { "targetId": tid, "type": "page" }
                                            }
                                        })
                                        .to_string()
                                        .into(),
                                    ))
                                    .await;
                                let _ = ws
                                    .send(TungMsg::Text(
                                        json!({
                                            "sessionId": sid,
                                            "method": "Page.frameAttached",
                                            "params": { "frameId": fid, "parentFrameId": Value::Null }
                                        })
                                        .to_string()
                                        .into(),
                                    ))
                                    .await;
                                let _ = ws
                                    .send(TungMsg::Text(
                                        json!({ "id": id, "result": { "targetId": tid } })
                                            .to_string()
                                            .into(),
                                    ))
                                    .await;
                            }
                            _ => {
                                let _ = ws
                                    .send(TungMsg::Text(json!({ "id": id, "result": {} }).to_string().into()))
                                    .await;
                            }
                        }
                    }
                });
            }
        });
        (format!("ws://{addr}/juggler"), log)
    }

    fn temp_runtime() -> (BrowserRuntimeManager, std::path::PathBuf) {
        let tmp = std::env::temp_dir().join(format!("km_sync_ut_{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = kameleo_core::config::EngineConfig::discover(
            Some(tmp.clone()),
            Some(tmp.join("data")),
            None,
            None,
        );
        let store = kameleo_core::store::ProfileStore::new(cfg.clone()).unwrap();
        (BrowserRuntimeManager::new(cfg, store), tmp)
    }

    #[tokio::test]
    async fn mock_cdp_and_juggler_dispatch_nav_tab_and_anti_bot_invariants() {
        let (rt, tmp) = temp_runtime();
        let (cdp_url, cdp_log) = spawn_mock_cdp_server((956.0, 940.0)).await;
        let (jg_url, jg_log) = spawn_mock_juggler_server().await;
        let sync = SyncManager::new();

        let master_ep = TargetEndpoint {
            profile_id: "master-1".into(),
            protocol: "cdp".into(),
            ws_url: cdp_url.clone(),
            snapshot: None,
            headless: true,
            verify_owner: false,
        };
        let slave_eps = vec![
            TargetEndpoint {
                profile_id: "slave-cdp".into(),
                protocol: "cdp".into(),
                ws_url: cdp_url,
                snapshot: None,
                headless: true,
                verify_owner: false,
            },
            TargetEndpoint {
                profile_id: "slave-jg".into(),
                protocol: "juggler".into(),
                ws_url: jg_url,
                snapshot: None,
                headless: true,
                verify_owner: false,
            },
        ];

        sync.start_internal(&rt, master_ep, slave_eps, false, 0, 0, SyncOptions::default())
            .await
            .unwrap();
        assert!(sync.is_active());

        // Mouse down with Ctrl|Shift (CDP = 10 -> Juggler = 6)
        let (_, _, res) = sync
            .dispatch_event(
                SyncInputEvent::MouseDown {
                    rx: 0.5,
                    ry: 0.5,
                    button: MouseButton::Left,
                    buttons: 1,
                    click_count: 1,
                    modifiers: MOD_CTRL | MOD_SHIFT,
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(res.len(), 2);
        assert!(res.iter().all(|r| r.ok));
        assert_eq!((res[0].x, res[0].y), (Some(478.0), Some(470.0)));
        assert_eq!((res[1].x, res[1].y), (Some(640.0), Some(360.0)));

        // Mouse up
        sync.dispatch_event(
            SyncInputEvent::MouseUp {
                rx: 0.5,
                ry: 0.5,
                button: MouseButton::Left,
                buttons: 0,
                click_count: 1,
                modifiers: 0,
            },
            true,
        )
        .await
        .unwrap();

        // Mouse wheel with Meta (CDP = 4 -> Juggler = 8)
        sync.dispatch_event(
            SyncInputEvent::MouseWheel {
                rx: 0.25,
                ry: 0.5,
                delta_x: 0.0,
                delta_y: 120.0,
                modifiers: MOD_META,
            },
            true,
        )
        .await
        .unwrap();

        // KeyDown Ctrl+C (CDP commands: ["copy"], Juggler no modifiers field)
        sync.dispatch_event(
            SyncInputEvent::KeyDown {
                key: "c".into(),
                code: "KeyC".into(),
                key_code: 67,
                text: None,
                unmodified_text: None,
                modifiers: MOD_CTRL,
                repeat: false,
                location: 0,
                commands: Vec::new(),
            },
            true,
        )
        .await
        .unwrap();

        // KeyDown printable 'a' + KeyUp
        sync.dispatch_event(
            SyncInputEvent::KeyDown {
                key: "a".into(),
                code: "KeyA".into(),
                key_code: 65,
                text: Some("a".into()),
                unmodified_text: Some("a".into()),
                modifiers: 0,
                repeat: false,
                location: 0,
                commands: Vec::new(),
            },
            true,
        )
        .await
        .unwrap();
        sync.dispatch_event(
            SyncInputEvent::KeyUp {
                key: "a".into(),
                code: "KeyA".into(),
                key_code: 65,
                modifiers: 0,
                location: 0,
            },
            true,
        )
        .await
        .unwrap();

        // InsertText CJK
        sync.dispatch_event(
            SyncInputEvent::InsertText {
                text: "你好同步".into(),
            },
            true,
        )
        .await
        .unwrap();

        // Navigate + Tab ops across both slaves
        let nav_res = sync
            .run_broadcast_navigate(&rt, "https://example.org/test", vec!["slave-cdp".into(), "slave-jg".into()])
            .await;
        assert!(nav_res.iter().all(|r| r.ok), "{nav_res:?}");

        for op in [
            TabOp::New {
                url: "https://example.org/tab2".into(),
            },
            TabOp::Back,
            TabOp::Forward,
            TabOp::Reload { ignore_cache: true },
            TabOp::Activate { index: 0 },
            TabOp::Close,
        ] {
            let tr = sync
                .run_broadcast_tab(&rt, op, vec!["slave-cdp".into(), "slave-jg".into()])
                .await;
            assert!(tr.iter().all(|r| r.ok), "{tr:?}");
        }

        // Unsafe URLs via router_with_state must return 400 and send ZERO extra WS frames
        let cdp_before = cdp_log.lock().unwrap().len();
        let jg_before = jg_log.lock().unwrap().len();
        let mut app = router_with_state(sync.clone(), rt.clone());
        for bad in [
            "file:///C:/Windows/win.ini",
            "javascript:alert(1)",
            "chrome://settings",
            "data:text/html,<h1>hi</h1>",
        ] {
            let req = axum::http::Request::builder()
                .method("POST")
                .uri("/api/sync/navigate")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(json!({ "url": bad }).to_string()))
                .unwrap();
            let resp = app.call(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "bad url {bad}");
            assert_eq!(
                resp.headers().get("cache-control").and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
        }
        assert_eq!(cdp_log.lock().unwrap().len(), cdp_before);
        assert_eq!(jg_log.lock().unwrap().len(), jg_before);

        // Verify CDP frames & zero forbidden anti-bot RPCs
        let cdp_frames = cdp_log.lock().unwrap().clone();
        for f in &cdp_frames {
            let m = f.get("method").and_then(Value::as_str).unwrap_or("");
            assert!(
                !matches!(
                    m,
                    "Runtime.enable"
                        | "Runtime.evaluate"
                        | "Runtime.addBinding"
                        | "Page.addScriptToEvaluateOnNewDocument"
                ),
                "forbidden CDP method sent: {m}"
            );
        }
        let cdp_md = cdp_frames
            .iter()
            .find(|f| {
                f["method"] == "Input.dispatchMouseEvent" && f["params"]["type"] == "mousePressed"
            })
            .expect("cdp mousePressed");
        assert_eq!(cdp_md["params"]["modifiers"], json!(10));
        assert_eq!(cdp_md["params"]["button"], json!("left"));
        assert_eq!(cdp_md["params"]["x"], json!(478.0));

        let cdp_copy = cdp_frames
            .iter()
            .find(|f| f["method"] == "Input.dispatchKeyEvent" && f["params"]["code"] == "KeyC")
            .expect("cdp Ctrl+C");
        assert_eq!(cdp_copy["params"]["commands"], json!(["copy"]));
        assert_eq!(cdp_copy["params"]["type"], json!("rawKeyDown"));

        let cdp_txt = cdp_frames
            .iter()
            .find(|f| f["method"] == "Input.insertText")
            .expect("cdp insertText");
        assert_eq!(cdp_txt["params"]["text"], json!("你好同步"));

        // Verify Juggler frames & exact Shift/Meta swap + zero Runtime.enable
        let jg_frames = jg_log.lock().unwrap().clone();
        for f in &jg_frames {
            let m = f.get("method").and_then(Value::as_str).unwrap_or("");
            assert!(!m.starts_with("Runtime."), "forbidden Juggler method sent: {m}");
        }
        let jg_md = jg_frames
            .iter()
            .find(|f| f["method"] == "Page.dispatchMouseEvent" && f["params"]["type"] == "mousedown")
            .expect("juggler mousedown");
        assert_eq!(jg_md["params"]["button"], json!(0));
        assert_eq!(jg_md["params"]["modifiers"], json!(6)); // Ctrl(2) | Shift(4)!

        let jg_wh = jg_frames
            .iter()
            .find(|f| f["method"] == "Page.dispatchWheelEvent")
            .expect("juggler wheel");
        assert_eq!(jg_wh["params"]["modifiers"], json!(8)); // Meta(4 -> 8)!
        assert_eq!(jg_wh["params"]["deltaZ"], json!(0.0));

        let jg_kd = jg_frames
            .iter()
            .find(|f| f["method"] == "Page.dispatchKeyEvent" && f["params"]["code"] == "KeyC")
            .expect("juggler keydown");
        assert!(jg_kd["params"].get("modifiers").is_none());

        let jg_txt = jg_frames
            .iter()
            .find(|f| f["method"] == "Page.insertText")
            .expect("juggler insertText");
        assert_eq!(jg_txt["params"]["text"], json!("你好同步"));

        assert!(sync.stop("test_done").await);
        assert!(!sync.is_active());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn mock_cdp_coalesces_mouse_move_and_flushes_before_mousedown() {
        let (rt, tmp) = temp_runtime();
        let (cdp_url, cdp_log) = spawn_mock_cdp_server((1000.0, 1000.0)).await;
        let sync = SyncManager::new();
        let ep = |id: &str| TargetEndpoint {
            profile_id: id.into(),
            protocol: "cdp".into(),
            ws_url: cdp_url.clone(),
            snapshot: None,
            headless: true,
            verify_owner: false,
        };
        let opts = SyncOptions {
            move_throttle_ms: 200,
            ..Default::default()
        };
        sync.start_internal(&rt, ep("m"), vec![ep("s")], false, 0, 0, opts)
            .await
            .unwrap();

        // Enqueue 25 rapid mouseMoves — latest-wins should keep (0.9, 0.9) and flush right before mouseDown.
        for i in 1..=25 {
            let v = if i == 25 { 0.9 } else { (i as f64) * 0.01 };
            sync.enqueue_event(SyncInputEvent::MouseMove {
                rx: v,
                ry: v,
                button: MouseButton::None,
                buttons: 0,
                modifiers: 0,
            });
        }
        sync.dispatch_event(
            SyncInputEvent::MouseDown {
                rx: 0.9,
                ry: 0.9,
                button: MouseButton::Left,
                buttons: 1,
                click_count: 1,
                modifiers: 0,
            },
            true,
        )
        .await
        .unwrap();

        let mouse_events: Vec<(String, f64)> = cdp_log
            .lock()
            .unwrap()
            .iter()
            .filter(|f| f["method"] == "Input.dispatchMouseEvent")
            .map(|f| {
                (
                    f["params"]["type"].as_str().unwrap_or("").to_string(),
                    f["params"]["x"].as_f64().unwrap_or(-1.0),
                )
            })
            .collect();
        let move_count = mouse_events.iter().filter(|(t, _)| t == "mouseMoved").count();
        assert!(move_count >= 1 && move_count <= 3, "expected coalesced moves, got {mouse_events:?}");
        let last_two = &mouse_events[mouse_events.len() - 2..];
        assert_eq!(last_two[0], ("mouseMoved".to_string(), 900.0));
        assert_eq!(last_two[1], ("mousePressed".to_string(), 900.0));

        let _ = sync.stop("test_done").await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn mock_cdp_paired_jitter_reuses_exact_offset_end_to_end() {
        let (rt, tmp) = temp_runtime();
        let (cdp_url, _cdp_log) = spawn_mock_cdp_server((1000.0, 1000.0)).await;
        let sync = SyncManager::new();
        let ep = |id: &str| TargetEndpoint {
            profile_id: id.into(),
            protocol: "cdp".into(),
            ws_url: cdp_url.clone(),
            snapshot: None,
            headless: true,
            verify_owner: false,
        };
        let opts = SyncOptions {
            jitter_px: 12,
            jitter_delay_ms: 0,
            ..Default::default()
        };
        sync.start_internal(&rt, ep("m"), vec![ep("s")], false, 0, 0, opts)
            .await
            .unwrap();

        let mut saw_nonzero = false;
        for _ in 0..20 {
            let (_, _, d) = sync
                .dispatch_event(
                    SyncInputEvent::MouseDown {
                        rx: 0.5,
                        ry: 0.5,
                        button: MouseButton::Left,
                        buttons: 1,
                        click_count: 1,
                        modifiers: 0,
                    },
                    true,
                )
                .await
                .unwrap();
            let (_, _, u) = sync
                .dispatch_event(
                    SyncInputEvent::MouseUp {
                        rx: 0.5,
                        ry: 0.5,
                        button: MouseButton::Left,
                        buttons: 0,
                        click_count: 1,
                        modifiers: 0,
                    },
                    true,
                )
                .await
                .unwrap();
            assert_eq!((d[0].x, d[0].y), (u[0].x, u[0].y));
            let dx = (d[0].x.unwrap() - 500.0).abs();
            let dy = (d[0].y.unwrap() - 500.0).abs();
            assert!(dx <= 12.0 && dy <= 12.0);
            if dx > 0.0 || dy > 0.0 {
                saw_nonzero = true;
            }
        }
        assert!(saw_nonzero, "expected jitterPx=12 to offset at least once in 20 clicks");

        let _ = sync.stop("test_done").await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn flush_move_does_not_starve_commands_when_jitter_exceeds_throttle() {
        // W2-B3: default UI settings have jitterDelayMs=35 > moveThrottleMs=33.
        let (rt, tmp) = temp_runtime();
        let (cdp_url, _cdp_log) = spawn_mock_cdp_server((1000.0, 1000.0)).await;
        let sync = SyncManager::new();
        let ep = |id: &str| TargetEndpoint {
            profile_id: id.into(),
            protocol: "cdp".into(),
            ws_url: cdp_url.clone(),
            snapshot: None,
            headless: true,
            verify_owner: false,
        };
        let opts = SyncOptions {
            move_throttle_ms: 16,
            jitter_delay_ms: 40,
            ..Default::default()
        };
        sync.start_internal(&rt, ep("m"), vec![ep("s")], false, 0, 0, opts)
            .await
            .unwrap();

        let sync_feeder = sync.clone();
        let feeder_stop = Arc::new(AtomicBool::new(false));
        let fs_flag = feeder_stop.clone();
        let feeder = tokio::spawn(async move {
            let mut i = 0u32;
            while !fs_flag.load(Ordering::Relaxed) {
                i = i.wrapping_add(1);
                let v = ((i % 90) as f64) / 100.0;
                sync_feeder.enqueue_event(SyncInputEvent::MouseMove {
                    rx: v,
                    ry: v,
                    button: MouseButton::None,
                    buttons: 0,
                    modifiers: 0,
                });
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        });

        let click_res = tokio::time::timeout(
            Duration::from_secs(2),
            sync.dispatch_event(
                SyncInputEvent::MouseDown {
                    rx: 0.5,
                    ry: 0.5,
                    button: MouseButton::Left,
                    buttons: 1,
                    click_count: 1,
                    modifiers: 0,
                },
                true,
            ),
        )
        .await
        .expect("mouseDown must not be starved by continuous mouseMove stream")
        .unwrap();
        assert_eq!(click_res.2.len(), 1);
        assert!(click_res.2[0].ok);

        feeder_stop.store(true, Ordering::Relaxed);
        let _ = feeder.await;
        assert!(sync.stop("test_done").await);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn shutdown_slaves_aborts_hung_worker_after_timeout() {
        // W2-B4: verify a stuck slave task (e.g. full queue or hung WS) is aborted rather than leaked.
        let (tx, _rx) = mpsc::channel::<SlaveCommand>(1);
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_t = dropped.clone();
        struct DropMark(Arc<AtomicBool>);
        impl Drop for DropMark {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let task = tokio::spawn(async move {
            let _mark = DropMark(dropped_t);
            std::future::pending::<()>().await;
        });
        let handle = SlaveHandle {
            profile_id: "hung-1".into(),
            protocol: "juggler".into(),
            tx,
            move_slot: Arc::new(MoveCoalescer::default()),
            status: Arc::new(SlaveSharedStatus::new()),
            task,
        };
        shutdown_slaves(vec![handle]).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(dropped.load(Ordering::SeqCst), "hung slave task must be aborted on timeout");
    }

    #[tokio::test]
    async fn start_internal_rejects_stopped_master_under_lifecycle_lock() {
        // W2-B6: verify_owner=true re-checks liveness inside lifecycle_lock.
        let (rt, tmp) = temp_runtime();
        let sync = SyncManager::new();
        let dead = |id: &str| TargetEndpoint {
            profile_id: id.into(),
            protocol: "cdp".into(),
            ws_url: "ws://127.0.0.1:1/dead".into(),
            snapshot: None,
            headless: true,
            verify_owner: true,
        };
        let err = sync
            .start_internal(&rt, dead("m-gone"), vec![dead("s-gone")], false, 0, 0, SyncOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.0, StatusCode::CONFLICT);
        assert_eq!(err.1, "master_not_running");
        assert!(!sync.is_active());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn options_validation_rejects_bad_slave_ids_without_mutating_options_and_413_is_no_store() {
        let (rt, tmp) = temp_runtime();
        let (cdp_url, _) = spawn_mock_cdp_server((800.0, 600.0)).await;
        let sync = SyncManager::new();
        let ep = |id: &str| TargetEndpoint {
            profile_id: id.into(),
            protocol: "cdp".into(),
            ws_url: cdp_url.clone(),
            snapshot: None,
            headless: true,
            verify_owner: false,
        };
        sync.start_internal(&rt, ep("m1"), vec![ep("s1")], false, 0, 0, SyncOptions::default())
            .await
            .unwrap();

        let mut app = router_with_state(sync.clone(), rt.clone());
        let bad_req = axum::http::Request::builder()
            .method("PATCH")
            .uri("/api/sync/options")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                json!({ "options": { "mouseClick": false }, "slaveIds": [] }).to_string(),
            ))
            .unwrap();
        let bad_resp = app.call(bad_req).await.unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);
        // Options must remain untouched after rejected slaveIds!
        assert_eq!(sync.status_json()["options"]["mouseClick"], json!(true));

        // 413 Payload Too Large must carry JSON + Cache-Control: no-store
        let big = vec![b'a'; SYNC_BODY_LIMIT + 1024];
        let big_req = axum::http::Request::builder()
            .method("POST")
            .uri("/api/sync/text")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(big))
            .unwrap();
        let big_resp = app.call(big_req).await.unwrap();
        assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            big_resp
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );

        let _ = sync.stop("test_done").await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(windows)]
    #[test]
    fn button_up_outside_content_releases_held_drag_and_drain_held_key_ups() {
        // W2-B5: releasing a held drag outside content clears held_buttons & clamps coords.
        let content = ContentRect {
            x: 100,
            y: 100,
            width: 400,
            height: 300,
            dpi: 96,
        };
        let mut held = 0u32;
        let mut clicks = ClickTracker::default();
        // Press left button inside content
        let down = win_hook::decode_mouse_event(
            windows_sys::Win32::UI::WindowsAndMessaging::WM_LBUTTONDOWN,
            300,
            250,
            0,
            100,
            0,
            content,
            &mut held,
            &mut clicks,
        );
        assert!(matches!(down, Some(SyncInputEvent::MouseDown { button: MouseButton::Left, .. })));
        assert_eq!(held, MouseButton::Left.mask_bit());
        // Release OUTSIDE content (above tab bar, x=900, y=10) -> must clear held & emit clamped MouseUp!
        let up = win_hook::decode_mouse_event(
            windows_sys::Win32::UI::WindowsAndMessaging::WM_LBUTTONUP,
            900,
            10,
            0,
            200,
            0,
            content,
            &mut held,
            &mut clicks,
        );
        match up {
            Some(SyncInputEvent::MouseUp {
                rx,
                ry,
                button: MouseButton::Left,
                buttons: 0,
                ..
            }) => {
                assert_eq!((rx, ry), (1.0, 0.0));
            }
            other => panic!("expected clamped MouseUp, got {other:?}"),
        }
        assert_eq!(held, 0);
        // Unheld button up outside content still dropped silently
        let stray = win_hook::decode_mouse_event(
            windows_sys::Win32::UI::WindowsAndMessaging::WM_LBUTTONUP,
            50,
            50,
            0,
            300,
            0,
            content,
            &mut held,
            &mut clicks,
        );
        assert!(stray.is_none());

        // Held modifier KeyUp synthesizer
        let mut vks = HashMap::new();
        vks.insert(0xA2, ("Control".to_string(), "ControlLeft".to_string(), 1));
        vks.insert(0xA0, ("Shift".to_string(), "ShiftLeft".to_string(), 1));
        let ups = win_hook::drain_held_key_ups(&mut vks);
        assert_eq!(ups.len(), 2);
        assert!(vks.is_empty());
        assert!(ups.iter().all(|e| matches!(e, SyncInputEvent::KeyUp { .. })));
    }

    #[tokio::test]
    async fn juggler_slave_ignores_navigation_events_when_track_nav_false() {
        let (rt, tmp) = temp_runtime();
        let (jg_url, _) = spawn_mock_juggler_server().await;
        let ep = TargetEndpoint {
            profile_id: "s-jg".into(),
            protocol: "juggler".into(),
            ws_url: jg_url,
            snapshot: None,
            headless: true,
            verify_owner: false,
        };
        let mut conn = ProtocolConn::connect(&ep, &rt).await.unwrap();
        assert!(!conn.track_nav);
        conn.handle_event(&json!({
            "sessionId": "jsid-1",
            "method": "Page.navigationCommitted",
            "params": { "frameId": "jf-1", "url": "https://example.com" }
        }));
        assert!(conn.nav_events.is_empty(), "slave conn must not accumulate nav_events");
        conn.enable_master_nav_events().await.unwrap();
        conn.handle_event(&json!({
            "sessionId": "jsid-1",
            "method": "Page.navigationCommitted",
            "params": { "frameId": "jf-1", "url": "https://example.com" }
        }));
        assert_eq!(conn.nav_events, vec!["https://example.com".to_string()]);
        conn.close().await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
