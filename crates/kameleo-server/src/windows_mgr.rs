//! Pure-Rust Win32 one-click window arrangement, tiling, monitor enumeration, and focus API (v2.3.0).
//!
//! Routes (mounted under `security_guard` with `token_always_required = true`, 64 KiB body cap,
//! `Cache-Control: no-store`):
//! - `GET  /api/windows/monitors`
//! - `GET  /api/windows`
//! - `POST /api/windows/arrange`
//! - `POST /api/windows/{id}/focus`
//!
//! Non-Windows builds answer `501 Not Implemented` (`code: "windows_only"`).

use std::collections::HashSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use kameleo_core::runtime::BrowserRuntimeManager;
use kameleo_core::store::canonical_profile_id;

use crate::vault::no_store;
use crate::AppState;

pub const WINDOWS_BODY_LIMIT: usize = 64 * 1024;
const MAX_ARRANGE_PROFILE_IDS: usize = 256;
const MIN_TILE_W: i32 = 200;
const MIN_TILE_H: i32 = 160;
const WARN_TILE_W: i32 = 320;
const WARN_TILE_H: i32 = 240;
const MAX_DWM_INSET: i32 = 24;
const DEFAULT_CHROME_BAR_CSS_PX: f64 = 84.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LayoutKind {
    Grid,
    Horizontal,
    Vertical,
    Cascade,
}

impl Default for LayoutKind {
    fn default() -> Self {
        Self::Grid
    }
}

impl LayoutKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Grid => "grid",
            Self::Horizontal => "horizontal",
            Self::Vertical => "vertical",
            Self::Cascade => "cascade",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MonitorInfo {
    pub index: usize,
    pub is_primary: bool,
    pub device_name: String,
    pub bounds: Rect,
    pub work_area: Rect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DwmInsets {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[derive(Debug, Clone, Copy)]
pub struct LayoutParams {
    pub layout: LayoutKind,
    pub cols: Option<u32>,
    pub rows: Option<u32>,
    pub gap: i32,
    pub padding: i32,
    pub fill_last_row: bool,
    pub tile_width: Option<i32>,
    pub tile_height: Option<i32>,
    pub cascade_offset_x: Option<i32>,
    pub cascade_offset_y: Option<i32>,
}

impl Default for LayoutParams {
    fn default() -> Self {
        Self {
            layout: LayoutKind::Grid,
            cols: None,
            rows: None,
            gap: 8,
            padding: 0,
            fill_last_row: false,
            tile_width: None,
            tile_height: None,
            cascade_offset_x: None,
            cascade_offset_y: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutResult {
    pub rects: Vec<Rect>,
    pub warnings: Vec<String>,
}

/// Primary resolved HWND metadata shared with `window_sync.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ResolvedHwnd {
    pub hwnd: isize,
    pub thread_id: u32,
    pub dpi: u32,
    pub minimized: bool,
}

/// Physical screen-space rectangle of the browser's web content viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ContentRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub dpi: u32,
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ArrangeRequest {
    profile_ids: Option<Vec<String>>,
    layout: Option<LayoutKind>,
    cols: Option<u32>,
    rows: Option<u32>,
    gap: Option<i32>,
    padding: Option<i32>,
    monitor_index: Option<usize>,
    monitor_mode: Option<String>,
    fill_last_row: Option<bool>,
    restore_minimized: Option<bool>,
    bring_to_front: Option<bool>,
    compensate_dwm_border: Option<bool>,
    include_secondary: Option<bool>,
    tile_width: Option<i32>,
    tile_height: Option<i32>,
    cascade_offset_x: Option<i32>,
    cascade_offset_y: Option<i32>,
}

/// Mount `/api/windows/*` routes on the main server router.
pub(crate) fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/api/windows/monitors", get(handle_list_monitors))
        .route("/api/windows", get(handle_list_windows))
        .route(
            "/api/windows/arrange",
            post(handle_arrange).layer(DefaultBodyLimit::max(WINDOWS_BODY_LIMIT)),
        )
        .route(
            "/api/windows/{id}/focus",
            post(handle_focus).layer(DefaultBodyLimit::max(WINDOWS_BODY_LIMIT)),
        )
}

fn json_ok(val: Value) -> Response {
    no_store(Json(val).into_response())
}

fn json_code_err(status: StatusCode, code: &str, msg: impl ToString) -> Response {
    no_store((status, Json(json!({ "error": msg.to_string(), "code": code }))).into_response())
}

/// Deterministic monitor ordering: primary monitor is always `index: 0`,
/// remaining monitors sorted by `(bounds.x, bounds.y, device_name)`.
pub fn sort_monitors(monitors: &mut [MonitorInfo]) {
    monitors.sort_by(|a, b| {
        b.is_primary
            .cmp(&a.is_primary)
            .then_with(|| a.bounds.x.cmp(&b.bounds.x))
            .then_with(|| a.bounds.y.cmp(&b.bounds.y))
            .then_with(|| a.device_name.cmp(&b.device_name))
    });
    for (i, m) in monitors.iter_mut().enumerate() {
        m.index = i;
    }
}

/// Compute per-edge invisible DWM shadow border insets (`extended - raw`), clamped to `0..=24` px.
pub fn compute_dwm_insets(raw: Rect, extended: Rect) -> DwmInsets {
    let raw_right = raw.x.saturating_add(raw.width);
    let raw_bottom = raw.y.saturating_add(raw.height);
    let ext_right = extended.x.saturating_add(extended.width);
    let ext_bottom = extended.y.saturating_add(extended.height);
    DwmInsets {
        left: extended.x.saturating_sub(raw.x).clamp(0, MAX_DWM_INSET),
        top: extended.y.saturating_sub(raw.y).clamp(0, MAX_DWM_INSET),
        right: raw_right.saturating_sub(ext_right).clamp(0, MAX_DWM_INSET),
        bottom: raw_bottom.saturating_sub(ext_bottom).clamp(0, MAX_DWM_INSET),
    }
}

/// Expand a desired visible target rect by DWM invisible border insets for `SetWindowPos`.
pub fn apply_dwm_insets(target: Rect, insets: DwmInsets) -> Rect {
    Rect {
        x: target.x.saturating_sub(insets.left),
        y: target.y.saturating_sub(insets.top),
        width: target
            .width
            .saturating_add(insets.left)
            .saturating_add(insets.right),
        height: target
            .height
            .saturating_add(insets.top)
            .saturating_add(insets.bottom),
    }
}

/// Distribute `total` pixels across `count` cells separated by `gap`, giving `+1 px`
/// to the first `remainder` cells so total width/height matches `total` with zero off-by-1 gaps.
fn distribute_spans(origin: i32, total: i32, count: usize, gap: i32) -> Vec<(i32, i32)> {
    if count == 0 {
        return Vec::new();
    }
    let c = count as i32;
    let total_gap = gap.saturating_mul(c.saturating_sub(1));
    let avail = total.saturating_sub(total_gap).max(0);
    let base = avail / c;
    let rem = avail % c;
    let mut out = Vec::with_capacity(count);
    let mut pos = origin;
    for i in 0..c {
        let len = base + if i < rem { 1 } else { 0 };
        out.push((pos, len));
        pos = pos.saturating_add(len).saturating_add(gap);
    }
    out
}

/// Pure-Rust deterministic layout calculation for `grid`, `horizontal`, `vertical`, and `cascade`.
pub fn compute_layout(work: Rect, n: usize, params: &LayoutParams) -> LayoutResult {
    if n == 0 {
        return LayoutResult {
            rects: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let max_pad_x = work.width.saturating_sub(MIN_TILE_W).max(0) / 2;
    let max_pad_y = work.height.saturating_sub(MIN_TILE_W).max(0) / 2;
    let pad = params.padding.clamp(0, 200).min(max_pad_x).min(max_pad_y);
    let inner = Rect {
        x: work.x.saturating_add(pad),
        y: work.y.saturating_add(pad),
        width: work.width.saturating_sub(pad.saturating_mul(2)).max(1),
        height: work.height.saturating_sub(pad.saturating_mul(2)).max(1),
    };
    let gap = params.gap.clamp(0, 64);

    let mut warnings: Vec<String> = Vec::new();
    let mut rects: Vec<Rect> = Vec::with_capacity(n);

    match params.layout {
        LayoutKind::Cascade => {
            let max_w = 1280.min(inner.width).max(MIN_TILE_W);
            let min_w = 400.min(max_w);
            let w = params
                .tile_width
                .map(|tw| tw.clamp(MIN_TILE_W, inner.width.max(MIN_TILE_W)))
                .unwrap_or_else(|| (inner.width.saturating_mul(3) / 4).clamp(min_w, max_w));

            let max_h = 820.min(inner.height).max(MIN_TILE_H);
            let min_h = 300.min(max_h);
            let h = params
                .tile_height
                .map(|th| th.clamp(MIN_TILE_H, inner.height.max(MIN_TILE_H)))
                .unwrap_or_else(|| (inner.height.saturating_mul(3) / 4).clamp(min_h, max_h));

            let dx = params.cascade_offset_x.unwrap_or(36).clamp(12, 120);
            let dy = params.cascade_offset_y.unwrap_or(36).clamp(12, 120);
            let steps_x = inner.width.saturating_sub(w) / dx;
            let steps_y = inner.height.saturating_sub(h) / dy;
            let max_steps = steps_x.min(steps_y).max(0) + 1;

            for i in 0..n {
                let step = (i as i32) % max_steps;
                rects.push(Rect {
                    x: inner.x.saturating_add(step.saturating_mul(dx)),
                    y: inner.y.saturating_add(step.saturating_mul(dy)),
                    width: w,
                    height: h,
                });
            }
            if w < WARN_TILE_W || h < WARN_TILE_H {
                warnings.push(format!("Tile size {w}x{h} is smaller than 320x240"));
            }
        }
        LayoutKind::Grid | LayoutKind::Horizontal | LayoutKind::Vertical => {
            let (cols, rows) = match params.layout {
                LayoutKind::Horizontal => (n as u32, 1u32),
                LayoutKind::Vertical => (1u32, n as u32),
                LayoutKind::Grid => {
                    let c = params
                        .cols
                        .map(|v| v.clamp(1, 16))
                        .unwrap_or_else(|| (n as f64).sqrt().ceil() as u32)
                        .min(n as u32)
                        .max(1);
                    let r = params
                        .rows
                        .map(|v| v.clamp(1, 16))
                        .unwrap_or_else(|| (n as u32).div_ceil(c))
                        .max(1);
                    (c, r)
                }
                LayoutKind::Cascade => unreachable!(),
            };

            let cols_us = cols as usize;
            let rows_us = rows as usize;
            let per_page = cols_us.saturating_mul(rows_us).max(1);
            let row_spans = distribute_spans(inner.y, inner.height, rows_us, gap);
            let full_col_spans = distribute_spans(inner.x, inner.width, cols_us, gap);

            let mut clamped_any = false;
            let mut small_any = false;
            let overflow_count = n.saturating_sub(per_page);

            for i in 0..n {
                let page = i / per_page;
                let slot = i % per_page;
                let r = slot / cols_us;
                let c = slot % cols_us;

                let page_items = (n - page * per_page).min(per_page);
                let last_row_idx = (page_items.saturating_sub(1)) / cols_us;
                let items_in_last_row = page_items - last_row_idx * cols_us;
                let use_fill = params.fill_last_row
                    && r == last_row_idx
                    && items_in_last_row > 0
                    && items_in_last_row < cols_us;

                let (raw_x, raw_w) = if use_fill {
                    let spans = distribute_spans(inner.x, inner.width, items_in_last_row, gap);
                    spans[c]
                } else {
                    full_col_spans[c]
                };
                let (raw_y, raw_h) = row_spans[r];

                let w = if raw_w < MIN_TILE_W {
                    clamped_any = true;
                    MIN_TILE_W
                } else {
                    raw_w
                };
                let h = if raw_h < MIN_TILE_H {
                    clamped_any = true;
                    MIN_TILE_H
                } else {
                    raw_h
                };
                if w < WARN_TILE_W || h < WARN_TILE_H {
                    small_any = true;
                }

                let mut x = raw_x;
                let mut y = raw_y;
                if page > 0 {
                    // Cascade overflow windows onto their wrapped cell so none vanish off-screen.
                    let shift = (page as i32).saturating_mul(24);
                    let max_x = inner.x.saturating_add(inner.width.saturating_sub(w).max(0));
                    let max_y = inner.y.saturating_add(inner.height.saturating_sub(h).max(0));
                    let avail_sx = max_x.saturating_sub(inner.x).max(0);
                    let avail_sy = max_y.saturating_sub(inner.y).max(0);
                    x = if raw_x.saturating_add(shift) <= max_x {
                        raw_x.saturating_add(shift)
                    } else if avail_sx > 0 {
                        inner.x.saturating_add(shift % avail_sx.saturating_add(1))
                    } else {
                        inner.x
                    };
                    y = if raw_y.saturating_add(shift) <= max_y {
                        raw_y.saturating_add(shift)
                    } else if avail_sy > 0 {
                        inner.y.saturating_add(shift % avail_sy.saturating_add(1))
                    } else {
                        inner.y
                    };
                }

                rects.push(Rect {
                    x,
                    y,
                    width: w,
                    height: h,
                });
            }

            if clamped_any {
                warnings.push(format!(
                    "Some tiles were clamped to minimum size {MIN_TILE_W}x{MIN_TILE_H}"
                ));
            } else if small_any {
                warnings.push("Some tiles are smaller than 320x240".to_string());
            }
            if overflow_count > 0 {
                warnings.push(format!(
                    "{overflow_count} window(s) exceeded {cols}x{rows} grid and were cascaded"
                ));
            }
        }
    }

    LayoutResult { rects, warnings }
}

/// Fallback content viewport estimator when `Chrome_RenderWidgetHostHWND` is absent (e.g. Junglefox).
pub(crate) fn estimate_fallback_content_rect(
    client: Rect,
    dpi: u32,
    cached_vp_css: Option<(f64, f64)>,
) -> Option<ContentRect> {
    if client.width <= 0 || client.height <= 0 {
        return None;
    }
    let eff_dpi = if dpi == 0 { 96 } else { dpi };
    let dpr = eff_dpi as f64 / 96.0;
    if let Some((vw, vh)) = cached_vp_css {
        if vw.is_finite() && vh.is_finite() && vw > 0.0 && vh > 0.0 {
            let content_w = ((vw * dpr).round() as i32).clamp(1, client.width);
            let content_h = ((vh * dpr).round() as i32).clamp(1, client.height);
            let top = client.y.saturating_add(client.height.saturating_sub(content_h));
            return Some(ContentRect {
                x: client.x,
                y: top,
                width: content_w,
                height: content_h,
                dpi: eff_dpi,
            });
        }
    }
    let chrome_h = ((DEFAULT_CHROME_BAR_CSS_PX * dpr).round() as i32)
        .clamp(0, client.height.saturating_sub(1));
    Some(ContentRect {
        x: client.x,
        y: client.y.saturating_add(chrome_h),
        width: client.width,
        height: (client.height - chrome_h).max(1),
        dpi: eff_dpi,
    })
}

/// Canonical class filter + preference check for top-level browser windows.
/// Returns `Some(is_preferred_class)` if allowed, `None` if explicitly rejected helper window.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn classify_browser_window_class(protocol: &str, class_name: &str) -> Option<bool> {
    if class_name == "#32770" {
        return None;
    }
    if protocol == "juggler" {
        match class_name {
            "MozillaWindowClass" => Some(true),
            "MozillaDropShadowWindowClass"
            | "MozillaDialogClass"
            | "MozillaTaskbarPreviewClass"
            | "MozillaHiddenWindowClass" => None,
            _ => Some(false),
        }
    } else {
        match class_name {
            "Chrome_WidgetWin_1" => Some(true),
            "Chrome_SystemMessageWindow" | "Chrome_WidgetWin_0" => None,
            _ => Some(false),
        }
    }
}

/// Ensure the process is `PER_MONITOR_AWARE_V2` so Win32 monitor/window rects match
/// physical hook coordinates (safe no-op when Tauri already set DPI awareness).
pub(crate) fn ensure_dpi_aware() {
    #[cfg(windows)]
    {
        use std::sync::Once;
        use windows_sys::Win32::UI::HiDpi::{
            SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        static INIT: Once = Once::new();
        INIT.call_once(|| unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        });
    }
}

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::cmp::Reverse;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, POINT, RECT};
    use windows_sys::Win32::Graphics::Dwm::{
        DwmGetWindowAttribute, DWMWA_CLOAKED, DWMWA_EXTENDED_FRAME_BOUNDS,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        ClientToScreen, EnumDisplayMonitors, GetMonitorInfoW, MonitorFromWindow, HDC, HMONITOR,
        MONITORINFO, MONITORINFOEXW, MONITOR_DEFAULTTONEAREST,
    };
    use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
    use windows_sys::Win32::UI::HiDpi::GetDpiForWindow;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, EnumChildWindows, EnumWindows, GetClassNameW, GetClientRect,
        GetForegroundWindow, GetWindow, GetWindowLongPtrW, GetWindowRect,
        GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, IsZoomed,
        SetForegroundWindow, SetWindowPos, ShowWindow, SystemParametersInfoW, GWL_EXSTYLE,
        GWL_STYLE, GW_OWNER, HWND_TOP, MONITORINFOF_PRIMARY, SPI_GETWORKAREA, SWP_NOACTIVATE,
        SWP_NOZORDER, SW_RESTORE, SW_SHOW, WS_CHILD, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
    };

    #[derive(Debug, Clone)]
    pub(super) struct MonitorEntry {
        pub hmonitor: isize,
        pub info: MonitorInfo,
    }

    #[derive(Debug, Clone)]
    pub(super) struct DiscoveredWindow {
        pub hwnd: isize,
        pub thread_id: u32,
        pub is_preferred: bool,
        pub minimized: bool,
        pub maximized: bool,
        pub z_index: usize,
        pub rect: Rect,
        pub dpi: u32,
        pub hmonitor: isize,
    }

    #[inline]
    fn to_hwnd(raw: isize) -> HWND {
        raw as HWND
    }

    #[inline]
    fn from_hwnd(h: HWND) -> isize {
        h as isize
    }

    #[inline]
    fn rect_from_win(r: RECT) -> Rect {
        Rect {
            x: r.left,
            y: r.top,
            width: r.right.saturating_sub(r.left),
            height: r.bottom.saturating_sub(r.top),
        }
    }

    fn get_class_name(hwnd: HWND) -> String {
        let mut buf = [0u16; 128];
        let len = unsafe { GetClassNameW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        if len <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])
    }

    fn get_window_dpi(hwnd: HWND) -> u32 {
        let d = unsafe { GetDpiForWindow(hwnd) };
        if d == 0 {
            96
        } else {
            d
        }
    }

    fn is_cloaked(hwnd: HWND) -> bool {
        let mut cloaked: u32 = 0;
        let hr = unsafe {
            DwmGetWindowAttribute(
                hwnd,
                DWMWA_CLOAKED as u32,
                (&mut cloaked as *mut u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            )
        };
        hr >= 0 && cloaked != 0
    }

    fn query_extended_frame(hwnd: HWND) -> Option<Rect> {
        let mut r: RECT = unsafe { std::mem::zeroed() };
        let hr = unsafe {
            DwmGetWindowAttribute(
                hwnd,
                DWMWA_EXTENDED_FRAME_BOUNDS as u32,
                (&mut r as *mut RECT).cast::<c_void>(),
                size_of::<RECT>() as u32,
            )
        };
        if hr >= 0 {
            Some(rect_from_win(r))
        } else {
            None
        }
    }

    fn query_window_rect(hwnd: HWND) -> Option<Rect> {
        let mut r: RECT = unsafe { std::mem::zeroed() };
        if unsafe { GetWindowRect(hwnd, &mut r) } != 0 {
            Some(rect_from_win(r))
        } else {
            None
        }
    }

    unsafe extern "system" fn monitor_enum_cb(
        hmon: HMONITOR,
        _hdc: HDC,
        _lprect: *mut RECT,
        lparam: LPARAM,
    ) -> BOOL {
        if lparam == 0 {
            return 0;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let out = &mut *(lparam as *mut Vec<MonitorEntry>);
            let mut mi: MONITORINFOEXW = std::mem::zeroed();
            mi.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
            if GetMonitorInfoW(hmon, (&mut mi as *mut MONITORINFOEXW).cast::<MONITORINFO>()) != 0 {
                let nul = mi
                    .szDevice
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(mi.szDevice.len());
                let device_name = String::from_utf16_lossy(&mi.szDevice[..nul]);
                out.push(MonitorEntry {
                    hmonitor: hmon as isize,
                    info: MonitorInfo {
                        index: 0,
                        is_primary: (mi.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0,
                        device_name,
                        bounds: rect_from_win(mi.monitorInfo.rcMonitor),
                        work_area: rect_from_win(mi.monitorInfo.rcWork),
                    },
                });
            }
        }));
        1
    }

    pub(super) fn list_monitors_internal() -> Vec<MonitorEntry> {
        ensure_dpi_aware();
        let mut entries: Vec<MonitorEntry> = Vec::new();
        unsafe {
            let _ = EnumDisplayMonitors(
                null_mut(),
                null(),
                Some(monitor_enum_cb),
                (&mut entries as *mut Vec<MonitorEntry>) as LPARAM,
            );
        }
        if entries.is_empty() {
            let mut rc: RECT = unsafe { std::mem::zeroed() };
            let ok = unsafe {
                SystemParametersInfoW(
                    SPI_GETWORKAREA,
                    0,
                    (&mut rc as *mut RECT).cast::<c_void>(),
                    0,
                )
            };
            let work = if ok != 0 && rc.right > rc.left && rc.bottom > rc.top {
                rect_from_win(rc)
            } else {
                Rect {
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1032,
                }
            };
            entries.push(MonitorEntry {
                hmonitor: 0,
                info: MonitorInfo {
                    index: 0,
                    is_primary: true,
                    device_name: r"\\.\DISPLAY1".to_string(),
                    bounds: work,
                    work_area: work,
                },
            });
        }
        entries.sort_by(|a, b| {
            b.info
                .is_primary
                .cmp(&a.info.is_primary)
                .then_with(|| a.info.bounds.x.cmp(&b.info.bounds.x))
                .then_with(|| a.info.bounds.y.cmp(&b.info.bounds.y))
                .then_with(|| a.info.device_name.cmp(&b.info.device_name))
        });
        for (i, e) in entries.iter_mut().enumerate() {
            e.info.index = i;
        }
        entries
    }

    pub(super) fn monitor_index_for(hmonitor: isize, monitors: &[MonitorEntry]) -> usize {
        if hmonitor != 0 {
            if let Some(found) = monitors.iter().find(|m| m.hmonitor == hmonitor) {
                return found.info.index;
            }
        }
        0
    }

    struct RawTopWindow {
        hwnd: isize,
        pid: u32,
        thread_id: u32,
        z_index: usize,
    }

    unsafe extern "system" fn top_window_enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam == 0 {
            return 0;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let list = &mut *(lparam as *mut Vec<RawTopWindow>);
            if IsWindowVisible(hwnd) == 0 {
                return;
            }
            if !GetWindow(hwnd, GW_OWNER).is_null() {
                return;
            }
            let style = GetWindowLongPtrW(hwnd, GWL_STYLE) as u32;
            if (style & WS_CHILD) != 0 {
                return;
            }
            let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32;
            if (ex_style & (WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE)) != 0 {
                return;
            }
            if is_cloaked(hwnd) {
                return;
            }
            let mut pid: u32 = 0;
            let tid = GetWindowThreadProcessId(hwnd, &mut pid);
            if pid == 0 {
                return;
            }
            let z = list.len();
            list.push(RawTopWindow {
                hwnd: from_hwnd(hwnd),
                pid,
                thread_id: tid,
                z_index: z,
            });
        }));
        1
    }

    pub(super) fn discover_profile_windows(
        runtime: &BrowserRuntimeManager,
        protocols: &HashMap<String, String>,
    ) -> HashMap<String, Vec<DiscoveredWindow>> {
        ensure_dpi_aware();
        let mut raw: Vec<RawTopWindow> = Vec::with_capacity(64);
        unsafe {
            let _ = EnumWindows(
                Some(top_window_enum_cb),
                (&mut raw as *mut Vec<RawTopWindow>) as LPARAM,
            );
        }
        if raw.is_empty() {
            return HashMap::new();
        }
        let pids: Vec<u32> = raw.iter().map(|r| r.pid).collect();
        let ownership = runtime.match_pids_to_profiles(&pids);
        if ownership.is_empty() {
            return HashMap::new();
        }

        let mut grouped: HashMap<String, Vec<DiscoveredWindow>> = HashMap::new();
        for cand in raw {
            let Some(profile_id) = ownership.get(&cand.pid) else {
                continue;
            };
            let protocol = protocols
                .get(profile_id)
                .map(String::as_str)
                .unwrap_or("cdp");
            let h = to_hwnd(cand.hwnd);
            let cls = get_class_name(h);
            let Some(is_preferred) = classify_browser_window_class(protocol, &cls) else {
                continue;
            };
            let minimized = unsafe { IsIconic(h) } != 0;
            let maximized = unsafe { IsZoomed(h) } != 0;
            let Some(rect) = query_window_rect(h) else {
                continue;
            };
            if !minimized && (rect.width < 120 || rect.height < 80) {
                continue;
            }
            let visible_rect = if !minimized {
                query_extended_frame(h).unwrap_or(rect)
            } else {
                rect
            };
            let hmonitor = unsafe { MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST) } as isize;
            let dpi = get_window_dpi(h);
            grouped
                .entry(profile_id.clone())
                .or_default()
                .push(DiscoveredWindow {
                    hwnd: cand.hwnd,
                    thread_id: cand.thread_id,
                    is_preferred,
                    minimized,
                    maximized,
                    z_index: cand.z_index,
                    rect: visible_rect,
                    dpi,
                    hmonitor,
                });
        }

        for list in grouped.values_mut() {
            list.sort_by_key(|w| {
                let area = (w.rect.width.max(0) as i64) * (w.rect.height.max(0) as i64);
                (!w.is_preferred, w.minimized, w.z_index, Reverse(area))
            });
        }
        grouped
    }

    fn verify_hwnd_owner(
        runtime: &BrowserRuntimeManager,
        profile_id: &str,
        h: HWND,
    ) -> Result<(), String> {
        if unsafe { IsWindow(h) } == 0 {
            return Err("window closed".to_string());
        }
        let mut pid: u32 = 0;
        unsafe {
            let _ = GetWindowThreadProcessId(h, &mut pid);
        }
        if pid == 0 || !runtime.owns_process_pid(profile_id, pid) {
            return Err("window no longer owned by profile".to_string());
        }
        Ok(())
    }

    pub(super) fn position_window(
        runtime: &BrowserRuntimeManager,
        profile_id: &str,
        hwnd_raw: isize,
        target: Rect,
        compensate_dwm: bool,
        set_z_top: bool,
        activate: bool,
    ) -> Result<bool, String> {
        let h = to_hwnd(hwnd_raw);
        verify_hwnd_owner(runtime, profile_id, h)?;
        let was_min = unsafe { IsIconic(h) } != 0;
        let was_max = unsafe { IsZoomed(h) } != 0;
        let restored = was_min || was_max;
        if restored {
            unsafe {
                let _ = ShowWindow(h, SW_RESTORE);
            }
        }
        let final_rect = if compensate_dwm {
            if let (Some(raw), Some(ext)) = (query_window_rect(h), query_extended_frame(h)) {
                apply_dwm_insets(target, compute_dwm_insets(raw, ext))
            } else {
                target
            }
        } else {
            target
        };

        let mut flags = 0u32;
        if !set_z_top {
            flags |= SWP_NOZORDER;
        }
        if !activate {
            flags |= SWP_NOACTIVATE;
        }
        let insert_after = if set_z_top { HWND_TOP } else { null_mut() };
        let ok = unsafe {
            SetWindowPos(
                h,
                insert_after,
                final_rect.x,
                final_rect.y,
                final_rect.width,
                final_rect.height,
                flags,
            )
        };
        if ok == 0 {
            return Err("SetWindowPos failed".to_string());
        }
        Ok(restored)
    }

    pub(super) fn focus_window(
        runtime: &BrowserRuntimeManager,
        profile_id: &str,
        hwnd_raw: isize,
    ) -> Result<(bool, bool), String> {
        ensure_dpi_aware();
        let h = to_hwnd(hwnd_raw);
        verify_hwnd_owner(runtime, profile_id, h)?;
        let restored = if unsafe { IsIconic(h) } != 0 {
            unsafe {
                let _ = ShowWindow(h, SW_RESTORE);
            }
            true
        } else {
            unsafe {
                let _ = ShowWindow(h, SW_SHOW);
            }
            false
        };
        let mut focused = unsafe { SetForegroundWindow(h) } != 0;
        if !focused {
            unsafe {
                let fg = GetForegroundWindow();
                let fg_tid = if !fg.is_null() {
                    GetWindowThreadProcessId(fg, null_mut())
                } else {
                    0
                };
                let cur_tid = GetCurrentThreadId();
                if fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0 {
                    let _ = BringWindowToTop(h);
                    focused = SetForegroundWindow(h) != 0;
                    let _ = AttachThreadInput(cur_tid, fg_tid, 0);
                } else {
                    let _ = BringWindowToTop(h);
                    focused = SetForegroundWindow(h) != 0;
                }
            }
        }
        Ok((focused, restored))
    }

    struct RenderChildSearch {
        best: Option<(i64, Rect)>,
    }

    unsafe extern "system" fn render_child_enum_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        if lparam == 0 {
            return 0;
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if IsWindowVisible(hwnd) == 0 {
                return;
            }
            let cls = get_class_name(hwnd);
            if cls != "Chrome_RenderWidgetHostHWND" {
                return;
            }
            let mut r: RECT = std::mem::zeroed();
            if GetWindowRect(hwnd, &mut r) == 0 {
                return;
            }
            let rect = rect_from_win(r);
            if rect.width < 32 || rect.height < 32 {
                return;
            }
            let area = (rect.width as i64) * (rect.height as i64);
            let search = &mut *(lparam as *mut RenderChildSearch);
            if search.best.map(|(a, _)| area > a).unwrap_or(true) {
                search.best = Some((area, rect));
            }
        }));
        1
    }

    pub(super) fn get_content_screen_rect_win(
        hwnd_raw: isize,
        protocol: &str,
        cached_vp_css: Option<(f64, f64)>,
    ) -> Option<ContentRect> {
        ensure_dpi_aware();
        if hwnd_raw == 0 {
            return None;
        }
        let h = to_hwnd(hwnd_raw);
        if unsafe { IsWindow(h) } == 0 || unsafe { IsIconic(h) } != 0 {
            return None;
        }
        let dpi = get_window_dpi(h);
        if protocol == "cdp" {
            let mut search = RenderChildSearch { best: None };
            unsafe {
                let _ = EnumChildWindows(
                    h,
                    Some(render_child_enum_cb),
                    (&mut search as *mut RenderChildSearch) as LPARAM,
                );
            }
            if let Some((_, rect)) = search.best {
                return Some(ContentRect {
                    x: rect.x,
                    y: rect.y,
                    width: rect.width,
                    height: rect.height,
                    dpi,
                });
            }
        }
        let mut cr: RECT = unsafe { std::mem::zeroed() };
        if unsafe { GetClientRect(h, &mut cr) } == 0 {
            return None;
        }
        let mut tl = POINT {
            x: cr.left,
            y: cr.top,
        };
        if unsafe { ClientToScreen(h, &mut tl) } == 0 {
            return None;
        }
        let client = Rect {
            x: tl.x,
            y: tl.y,
            width: cr.right.saturating_sub(cr.left),
            height: cr.bottom.saturating_sub(cr.top),
        };
        estimate_fallback_content_rect(client, dpi, cached_vp_css)
    }

    pub(super) fn is_window_valid_win(hwnd_raw: isize) -> bool {
        if hwnd_raw == 0 {
            return false;
        }
        unsafe { IsWindow(to_hwnd(hwnd_raw)) != 0 }
    }
}

/// Resolve the primary visible desktop HWND of a live non-headless profile.
pub(crate) fn find_primary_hwnd(
    runtime: &BrowserRuntimeManager,
    profile_id: &str,
) -> Option<ResolvedHwnd> {
    #[cfg(windows)]
    {
        let snap = runtime.get_running_snapshot(profile_id)?;
        if snap.headless {
            return None;
        }
        let mut protocols = std::collections::HashMap::with_capacity(1);
        protocols.insert(snap.profile_id.clone(), snap.automation_protocol.clone());
        let grouped = win32::discover_profile_windows(runtime, &protocols);
        let first = grouped.get(&snap.profile_id)?.first()?;
        Some(ResolvedHwnd {
            hwnd: first.hwnd,
            thread_id: first.thread_id,
            dpi: first.dpi,
            minimized: first.minimized,
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (runtime, profile_id);
        None
    }
}

/// Return `true` when `hwnd` still names a live OS window handle.
pub(crate) fn is_window_valid(hwnd: isize) -> bool {
    #[cfg(windows)]
    {
        win32::is_window_valid_win(hwnd)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
        false
    }
}

/// Physical screen rectangle of the web page viewport inside `hwnd`.
///
/// On Chroma (`"cdp"`), locates `Chrome_RenderWidgetHostHWND` directly (zero CDP traffic).
/// On Junglefox (`"juggler"`) or fallback, uses `GetClientRect` + `ClientToScreen` bottom-anchored
/// to `cached_vp_css` (or subtracts estimated chrome bar height scaled by DPI).
pub(crate) fn get_content_screen_rect(
    hwnd: isize,
    protocol: &str,
    cached_vp_css: Option<(f64, f64)>,
) -> Option<ContentRect> {
    #[cfg(windows)]
    {
        win32::get_content_screen_rect_win(hwnd, protocol, cached_vp_css)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, protocol, cached_vp_css);
        None
    }
}

/// Estimate CSS viewport `(width, height)` for a non-headless window using Win32 client rect / DPR.
pub(crate) fn estimate_window_css_viewport(hwnd: isize, protocol: &str) -> Option<(f64, f64)> {
    let content = get_content_screen_rect(hwnd, protocol, None)?;
    let dpr = (content.dpi.max(96) as f64) / 96.0;
    let w = (content.width as f64 / dpr).max(1.0);
    let h = (content.height as f64 / dpr).max(1.0);
    Some((w.round(), h.round()))
}

// ---------------------------------------------------------------------------
// HTTP Handlers
// ---------------------------------------------------------------------------

async fn handle_list_monitors() -> Response {
    #[cfg(not(windows))]
    {
        json_code_err(
            StatusCode::NOT_IMPLEMENTED,
            "windows_only",
            "Window monitor enumeration is only available on Windows",
        )
    }
    #[cfg(windows)]
    {
        match tokio::task::spawn_blocking(win32::list_monitors_internal).await {
            Ok(entries) => {
                let monitors: Vec<MonitorInfo> = entries.into_iter().map(|e| e.info).collect();
                json_ok(json!({ "monitors": monitors }))
            }
            Err(e) => json_code_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "monitor_enum_failed",
                format!("Failed to enumerate monitors: {e}"),
            ),
        }
    }
}

async fn handle_list_windows(State(st): State<Arc<AppState>>) -> Response {
    #[cfg(not(windows))]
    {
        let _ = st;
        json_code_err(
            StatusCode::NOT_IMPLEMENTED,
            "windows_only",
            "Window listing is only available on Windows",
        )
    }
    #[cfg(windows)]
    {
        let runtime = st.runtime.clone();
        match tokio::task::spawn_blocking(move || {
            let snaps = runtime.list_running_snapshots();
            let monitors = win32::list_monitors_internal();
            let protocols: std::collections::HashMap<String, String> = snaps
                .iter()
                .map(|s| (s.profile_id.clone(), s.automation_protocol.clone()))
                .collect();
            let discovered = win32::discover_profile_windows(&runtime, &protocols);
            let mut out = Vec::with_capacity(snaps.len());
            for snap in snaps {
                if snap.headless {
                    out.push(json!({
                        "profileId": snap.profile_id,
                        "protocol": snap.automation_protocol,
                        "headless": true,
                        "hasWindow": false,
                        "hwndCount": 0,
                        "minimized": false,
                        "maximized": false,
                        "monitorIndex": Value::Null,
                        "rect": Value::Null,
                        "dpi": Value::Null,
                    }));
                    continue;
                }
                if let Some(list) = discovered.get(&snap.profile_id) {
                    if let Some(primary) = list.first() {
                        let mon_idx = win32::monitor_index_for(primary.hmonitor, &monitors);
                        out.push(json!({
                            "profileId": snap.profile_id,
                            "protocol": snap.automation_protocol,
                            "headless": false,
                            "hasWindow": true,
                            "hwndCount": list.len(),
                            "minimized": primary.minimized,
                            "maximized": primary.maximized,
                            "monitorIndex": mon_idx,
                            "rect": primary.rect,
                            "dpi": primary.dpi,
                        }));
                        continue;
                    }
                }
                out.push(json!({
                    "profileId": snap.profile_id,
                    "protocol": snap.automation_protocol,
                    "headless": false,
                    "hasWindow": false,
                    "hwndCount": 0,
                    "minimized": false,
                    "maximized": false,
                    "monitorIndex": Value::Null,
                    "rect": Value::Null,
                    "dpi": Value::Null,
                }));
            }
            out
        })
        .await
        {
            Ok(windows) => json_ok(json!({ "windows": windows })),
            Err(e) => json_code_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "window_list_failed",
                format!("Failed to list browser windows: {e}"),
            ),
        }
    }
}

fn parse_arrange_request(body: &Bytes) -> Result<ArrangeRequest, Response> {
    if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(ArrangeRequest::default());
    }
    let val: Value = serde_json::from_slice(body).map_err(|e| {
        json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            format!("Invalid JSON body: {e}"),
        )
    })?;
    if !val.is_object() {
        return Err(json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "Request body must be a JSON object",
        ));
    }
    serde_json::from_value::<ArrangeRequest>(val).map_err(|e| {
        json_code_err(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            format!("Invalid arrange parameters: {e}"),
        )
    })
}

fn canonicalize_profile_ids(raw: Vec<String>) -> Result<Vec<String>, Response> {
    if raw.len() > MAX_ARRANGE_PROFILE_IDS {
        return Err(json_code_err(
            StatusCode::BAD_REQUEST,
            "too_many_profiles",
            format!("At most {MAX_ARRANGE_PROFILE_IDS} profileIds allowed"),
        ));
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut seen = HashSet::with_capacity(raw.len());
    for item in raw {
        let Some(canon) = canonical_profile_id(&item) else {
            return Err(json_code_err(
                StatusCode::BAD_REQUEST,
                "invalid_profile_id",
                "Invalid profileId in request",
            ));
        };
        if seen.insert(canon.clone()) {
            out.push(canon);
        }
    }
    Ok(out)
}

async fn handle_arrange(
    State(st): State<Arc<AppState>>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    #[cfg(not(windows))]
    {
        let _ = (st, body);
        json_code_err(
            StatusCode::NOT_IMPLEMENTED,
            "windows_only",
            "Window arrangement is only available on Windows",
        )
    }
    #[cfg(windows)]
    {
        let body = match body {
            Ok(b) => b,
            Err(rej) => {
                let status = rej.status();
                let code = if status == StatusCode::PAYLOAD_TOO_LARGE {
                    "payload_too_large"
                } else {
                    "invalid_body"
                };
                return json_code_err(status, code, rej.body_text());
            }
        };
        let req = match parse_arrange_request(&body) {
            Ok(r) => r,
            Err(resp) => return resp,
        };
        let requested_ids = match req.profile_ids {
            Some(ids) => match canonicalize_profile_ids(ids) {
                Ok(c) => Some(c),
                Err(resp) => return resp,
            },
            None => None,
        };
        let monitor_mode = req
            .monitor_mode
            .as_deref()
            .unwrap_or("index")
            .trim()
            .to_ascii_lowercase();
        if monitor_mode != "index" && monitor_mode != "active" {
            return json_code_err(
                StatusCode::BAD_REQUEST,
                "invalid_monitor_mode",
                "monitorMode must be \"index\" or \"active\"",
            );
        }

        let layout = req.layout.unwrap_or(LayoutKind::Grid);
        let params = LayoutParams {
            layout,
            cols: req.cols,
            rows: req.rows,
            gap: req.gap.unwrap_or(8),
            padding: req.padding.unwrap_or(0),
            fill_last_row: req.fill_last_row.unwrap_or(false),
            tile_width: req.tile_width,
            tile_height: req.tile_height,
            cascade_offset_x: req.cascade_offset_x,
            cascade_offset_y: req.cascade_offset_y,
        };
        let monitor_index_req = req.monitor_index.unwrap_or(0);
        let restore_minimized = req.restore_minimized.unwrap_or(true);
        let bring_to_front = req.bring_to_front.unwrap_or(false);
        let compensate_dwm = req.compensate_dwm_border.unwrap_or(true);
        let include_secondary = req.include_secondary.unwrap_or(false);

        let runtime = st.runtime.clone();
        let outcome = tokio::task::spawn_blocking(move || -> Result<(Value, usize), (StatusCode, &'static str, String)> {
            let monitors = win32::list_monitors_internal();
            if monitor_mode == "index" && monitor_index_req >= monitors.len() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "invalid_monitor",
                    format!(
                        "monitorIndex {monitor_index_req} out of range (available: 0..{})",
                        monitors.len()
                    ),
                ));
            }

            let snaps = runtime.list_running_snapshots();
            let snap_map: std::collections::HashMap<String, kameleo_core::runtime::RunningStatusSnapshot> = snaps
                .iter()
                .cloned()
                .map(|s| (s.profile_id.clone(), s))
                .collect();
            let protocols: std::collections::HashMap<String, String> = snaps
                .iter()
                .map(|s| (s.profile_id.clone(), s.automation_protocol.clone()))
                .collect();
            let discovered = win32::discover_profile_windows(&runtime, &protocols);

            let ordered_ids: Vec<String> = match requested_ids {
                Some(ids) => ids,
                None => snaps.iter().map(|s| s.profile_id.clone()).collect(),
            };

            enum SlotItem {
                Target {
                    profile_id: String,
                    hwnd: isize,
                },
                Skipped {
                    profile_id: String,
                    reason: &'static str,
                },
            }

            let mut plan: Vec<SlotItem> = Vec::with_capacity(ordered_ids.len());
            let mut target_count: usize = 0;
            let mut first_hmonitor: isize = 0;

            for pid in ordered_ids {
                let Some(snap) = snap_map.get(&pid) else {
                    plan.push(SlotItem::Skipped {
                        profile_id: pid,
                        reason: "not_running",
                    });
                    continue;
                };
                if snap.headless {
                    plan.push(SlotItem::Skipped {
                        profile_id: pid,
                        reason: "headless",
                    });
                    continue;
                }
                let Some(wins) = discovered.get(&pid) else {
                    plan.push(SlotItem::Skipped {
                        profile_id: pid,
                        reason: "no_window",
                    });
                    continue;
                };
                let slice: &[win32::DiscoveredWindow] = if include_secondary {
                    wins.as_slice()
                } else {
                    &wins[..1]
                };
                for w in slice {
                    if w.minimized && !restore_minimized {
                        plan.push(SlotItem::Skipped {
                            profile_id: pid.clone(),
                            reason: "minimized_skipped",
                        });
                        continue;
                    }
                    if first_hmonitor == 0 && w.hmonitor != 0 {
                        first_hmonitor = w.hmonitor;
                    }
                    plan.push(SlotItem::Target {
                        profile_id: pid.clone(),
                        hwnd: w.hwnd,
                    });
                    target_count += 1;
                }
            }

            let chosen_mon_idx = if monitor_mode == "active" {
                win32::monitor_index_for(first_hmonitor, &monitors)
            } else {
                monitor_index_req
            };
            let work_area = monitors[chosen_mon_idx].info.work_area;
            let layout_res = compute_layout(work_area, target_count, &params);
            let set_z_top = bring_to_front || layout == LayoutKind::Cascade;

            let mut results: Vec<Value> = Vec::with_capacity(plan.len());
            let mut arranged_count: usize = 0;
            let mut skipped_count: usize = 0;
            let mut rect_idx: usize = 0;

            for item in plan {
                match item {
                    SlotItem::Skipped { profile_id, reason } => {
                        skipped_count += 1;
                        results.push(json!({
                            "profileId": profile_id,
                            "status": "skipped",
                            "reason": reason,
                        }));
                    }
                    SlotItem::Target { profile_id, hwnd } => {
                        let target_rect = layout_res.rects[rect_idx];
                        rect_idx += 1;
                        match win32::position_window(
                            &runtime,
                            &profile_id,
                            hwnd,
                            target_rect,
                            compensate_dwm,
                            set_z_top,
                            bring_to_front,
                        ) {
                            Ok(restored) => {
                                arranged_count += 1;
                                results.push(json!({
                                    "profileId": profile_id,
                                    "status": "arranged",
                                    "rect": target_rect,
                                    "restored": restored,
                                }));
                            }
                            Err(err) => {
                                results.push(json!({
                                    "profileId": profile_id,
                                    "status": "error",
                                    "error": err,
                                }));
                            }
                        }
                    }
                }
            }

            Ok((
                json!({
                    "ok": true,
                    "layout": layout.as_str(),
                    "monitorIndex": chosen_mon_idx,
                    "workArea": work_area,
                    "arrangedCount": arranged_count,
                    "skippedCount": skipped_count,
                    "warnings": layout_res.warnings,
                    "results": results,
                }),
                arranged_count,
            ))
        })
        .await;

        match outcome {
            Ok(Ok((payload, arranged_count))) => {
                if arranged_count > 0 {
                    st.sync.invalidate_viewports();
                }
                json_ok(payload)
            }
            Ok(Err((status, code, msg))) => json_code_err(status, code, msg),
            Err(e) => json_code_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "arrange_failed",
                format!("Window arrange task failed: {e}"),
            ),
        }
    }
}

async fn handle_focus(
    State(st): State<Arc<AppState>>,
    AxumPath(raw_id): AxumPath<String>,
) -> Response {
    #[cfg(not(windows))]
    {
        let _ = (st, raw_id);
        json_code_err(
            StatusCode::NOT_IMPLEMENTED,
            "windows_only",
            "Window focus is only available on Windows",
        )
    }
    #[cfg(windows)]
    {
        let Some(id) = canonical_profile_id(&raw_id) else {
            return json_code_err(StatusCode::NOT_FOUND, "not_found", "Profile not found");
        };
        let Some(snap) = st.runtime.get_running_snapshot(&id) else {
            return json_code_err(
                StatusCode::CONFLICT,
                "not_running",
                "Profile is not running",
            );
        };
        if snap.headless {
            return json_code_err(
                StatusCode::CONFLICT,
                "headless",
                "Headless profile has no visible desktop window",
            );
        }
        let runtime = st.runtime.clone();
        let pid = id.clone();
        match tokio::task::spawn_blocking(move || {
            let Some(resolved) = find_primary_hwnd(&runtime, &pid) else {
                return Err((
                    StatusCode::NOT_FOUND,
                    "no_window",
                    "No visible window found for running profile".to_string(),
                ));
            };
            win32::focus_window(&runtime, &pid, resolved.hwnd).map_err(|e| {
                (
                    StatusCode::NOT_FOUND,
                    "no_window",
                    format!("Unable to focus window: {e}"),
                )
            })
        })
        .await
        {
            Ok(Ok((focused, restored))) => json_ok(json!({
                "ok": true,
                "profileId": id,
                "focused": focused,
                "restored": restored,
            })),
            Ok(Err((status, code, msg))) => json_code_err(status, code, msg),
            Err(e) => json_code_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "focus_failed",
                format!("Window focus task failed: {e}"),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FHD: Rect = Rect {
        x: 0,
        y: 0,
        width: 1920,
        height: 1032,
    };

    #[test]
    fn grid_layout_handles_zero_and_various_counts() {
        let r0 = compute_layout(FHD, 0, &LayoutParams::default());
        assert!(r0.rects.is_empty());
        assert!(r0.warnings.is_empty());

        for n in [1, 2, 3, 4, 5, 6, 9, 10] {
            let res = compute_layout(
                FHD,
                n,
                &LayoutParams {
                    gap: 8,
                    padding: 0,
                    ..Default::default()
                },
            );
            assert_eq!(res.rects.len(), n, "n={n}");
            for r in &res.rects {
                assert!(r.width >= MIN_TILE_W, "n={n} r={r:?}");
                assert!(r.height >= MIN_TILE_H, "n={n} r={r:?}");
                assert!(r.x >= FHD.x && r.y >= FHD.y);
            }
        }
    }

    #[test]
    fn remainder_distribution_fills_exact_width_and_height() {
        // 1920 / 3 = 640 exact; 2560 / 3 = 854, 853, 853 (sum = 2560)
        let spans_1920 = distribute_spans(0, 1920, 3, 0);
        assert_eq!(spans_1920, vec![(0, 640), (640, 640), (1280, 640)]);

        let spans_2560 = distribute_spans(0, 2560, 3, 0);
        assert_eq!(spans_2560, vec![(0, 854), (854, 853), (1707, 853)]);
        let last = spans_2560.last().unwrap();
        assert_eq!(last.0 + last.1, 2560);

        // With gap = 8 across 3 cols on 1920: avail = 1904 -> 635, 635, 634
        let qhd_gap = compute_layout(
            Rect {
                x: 100,
                y: 50,
                width: 1920,
                height: 1000,
            },
            3,
            &LayoutParams {
                layout: LayoutKind::Horizontal,
                gap: 8,
                padding: 10,
                ..Default::default()
            },
        );
        // inner width = 1900, total gap = 16, avail = 1884 -> 628, 628, 628
        assert_eq!(qhd_gap.rects[0].x, 110);
        assert_eq!(qhd_gap.rects[0].width, 628);
        assert_eq!(qhd_gap.rects[1].x, 110 + 628 + 8);
        assert_eq!(qhd_gap.rects[2].x + qhd_gap.rects[2].width, 100 + 1920 - 10);
    }

    #[test]
    fn grid_fill_last_row_false_vs_true() {
        let uniform = compute_layout(
            FHD,
            3,
            &LayoutParams {
                cols: Some(2),
                gap: 0,
                fill_last_row: false,
                ..Default::default()
            },
        );
        assert_eq!(uniform.rects[0].width, 960);
        assert_eq!(uniform.rects[2].width, 960);

        let filled = compute_layout(
            FHD,
            3,
            &LayoutParams {
                cols: Some(2),
                gap: 0,
                fill_last_row: true,
                ..Default::default()
            },
        );
        assert_eq!(filled.rects[0].width, 960);
        assert_eq!(filled.rects[2].width, 1920);
        assert_eq!(filled.rects[2].x, 0);
    }

    #[test]
    fn grid_overflow_wraps_with_cascade_and_warning() {
        let res = compute_layout(
            FHD,
            5,
            &LayoutParams {
                cols: Some(2),
                rows: Some(2),
                gap: 0,
                ..Default::default()
            },
        );
        assert_eq!(res.rects.len(), 5);
        assert_eq!(res.rects[4].x, res.rects[0].x + 24);
        assert_eq!(res.rects[4].y, res.rects[0].y + 24);
        assert!(res.warnings.iter().any(|w| w.contains("exceeded")));
    }

    #[test]
    fn vertical_and_horizontal_layouts() {
        let v = compute_layout(
            FHD,
            4,
            &LayoutParams {
                layout: LayoutKind::Vertical,
                gap: 4,
                ..Default::default()
            },
        );
        assert_eq!(v.rects.len(), 4);
        assert!(v.rects.iter().all(|r| r.width == 1920));
        assert_eq!(v.rects[3].y + v.rects[3].height, 1032);

        let h = compute_layout(
            FHD,
            4,
            &LayoutParams {
                layout: LayoutKind::Horizontal,
                gap: 4,
                ..Default::default()
            },
        );
        assert!(h.rects.iter().all(|r| r.height == 1032));
        assert_eq!(h.rects[3].x + h.rects[3].width, 1920);
    }

    #[test]
    fn cascade_layout_wraps_cleanly() {
        let res = compute_layout(
            Rect {
                x: 0,
                y: 0,
                width: 1000,
                height: 700,
            },
            20,
            &LayoutParams {
                layout: LayoutKind::Cascade,
                cascade_offset_x: Some(40),
                cascade_offset_y: Some(40),
                ..Default::default()
            },
        );
        assert_eq!(res.rects.len(), 20);
        // w = 750, h = 525 -> steps_x = 6, steps_y = 4 -> max_steps = 5
        assert_eq!(res.rects[0], res.rects[5]);
        assert_eq!(res.rects[1].x, 40);
        assert_eq!(res.rects[1].y, 40);
        for r in &res.rects {
            assert!(r.x + r.width <= 1000);
            assert!(r.y + r.height <= 700);
        }
    }

    #[test]
    fn many_windows_clamp_to_minimum_tile_with_warning() {
        let small = Rect {
            x: 0,
            y: 0,
            width: 1366,
            height: 768,
        };
        let res = compute_layout(
            small,
            25,
            &LayoutParams {
                layout: LayoutKind::Grid,
                gap: 8,
                padding: 500, // clamped safely
                ..Default::default()
            },
        );
        assert_eq!(res.rects.len(), 25);
        assert!(res.rects.iter().all(|r| r.width >= MIN_TILE_W && r.height >= MIN_TILE_H));
        assert!(!res.warnings.is_empty());
    }

    #[test]
    fn dwm_insets_clamp_to_0_24_and_apply() {
        let raw = Rect {
            x: 93,
            y: 100,
            width: 814,
            height: 607,
        };
        let ext = Rect {
            x: 100,
            y: 100,
            width: 800,
            height: 600,
        };
        let ins = compute_dwm_insets(raw, ext);
        assert_eq!(
            ins,
            DwmInsets {
                left: 7,
                top: 0,
                right: 7,
                bottom: 7
            }
        );
        let adj = apply_dwm_insets(
            Rect {
                x: 0,
                y: 0,
                width: 960,
                height: 1032,
            },
            ins,
        );
        assert_eq!(
            adj,
            Rect {
                x: -7,
                y: 0,
                width: 974,
                height: 1039
            }
        );

        // Negative & extreme values safely clamped
        let extreme = compute_dwm_insets(
            Rect {
                x: 100,
                y: 100,
                width: 800,
                height: 600,
            },
            Rect {
                x: 50,
                y: 200,
                width: 500,
                height: 200,
            },
        );
        assert_eq!(
            extreme,
            DwmInsets {
                left: 0,
                top: 24,
                right: 24,
                bottom: 24
            }
        );
    }

    #[test]
    fn monitor_sorting_puts_primary_first_then_left_to_right() {
        let mut mons = vec![
            MonitorInfo {
                index: 9,
                is_primary: false,
                device_name: "D3".into(),
                bounds: Rect {
                    x: 1920,
                    y: 0,
                    width: 1920,
                    height: 1080,
                },
                work_area: Rect {
                    x: 1920,
                    y: 0,
                    width: 1920,
                    height: 1040,
                },
            },
            MonitorInfo {
                index: 5,
                is_primary: false,
                device_name: "D2".into(),
                bounds: Rect {
                    x: -1920,
                    y: 0,
                    width: 1920,
                    height: 1080,
                },
                work_area: Rect {
                    x: -1920,
                    y: 0,
                    width: 1920,
                    height: 1040,
                },
            },
            MonitorInfo {
                index: 2,
                is_primary: true,
                device_name: "D1".into(),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                },
                work_area: Rect {
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1032,
                },
            },
        ];
        sort_monitors(&mut mons);
        assert_eq!(mons[0].device_name, "D1");
        assert_eq!(mons[0].index, 0);
        assert_eq!(mons[1].device_name, "D2");
        assert_eq!(mons[1].index, 1);
        assert_eq!(mons[2].device_name, "D3");
        assert_eq!(mons[2].index, 2);
    }

    #[test]
    fn fallback_content_rect_bottom_anchors_cached_viewport_or_chrome_estimate() {
        let client = Rect {
            x: 10,
            y: 20,
            width: 1200,
            height: 900,
        };
        let with_vp = estimate_fallback_content_rect(client, 144, Some((800.0, 500.0))).unwrap();
        // dpr = 1.5 -> 1200 x 750, bottom-anchored at y = 20 + (900 - 750) = 170
        assert_eq!(
            with_vp,
            ContentRect {
                x: 10,
                y: 170,
                width: 1200,
                height: 750,
                dpi: 144
            }
        );

        let no_vp = estimate_fallback_content_rect(client, 96, None).unwrap();
        assert_eq!(no_vp.y, 20 + 84);
        assert_eq!(no_vp.height, 900 - 84);
    }

    #[test]
    fn browser_window_class_filter_rejects_helpers() {
        assert_eq!(classify_browser_window_class("cdp", "Chrome_WidgetWin_1"), Some(true));
        assert_eq!(classify_browser_window_class("cdp", "Chrome_WidgetWin_0"), None);
        assert_eq!(classify_browser_window_class("cdp", "Chrome_SystemMessageWindow"), None);
        assert_eq!(classify_browser_window_class("juggler", "MozillaWindowClass"), Some(true));
        assert_eq!(classify_browser_window_class("juggler", "MozillaDialogClass"), None);
        assert_eq!(classify_browser_window_class("juggler", "MozillaDropShadowWindowClass"), None);
        assert_eq!(classify_browser_window_class("juggler", "MozillaHiddenWindowClass"), None);
        assert_eq!(classify_browser_window_class("cdp", "#32770"), None);
        assert_eq!(classify_browser_window_class("juggler", "#32770"), None);
    }
}
