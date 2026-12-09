//! Native Windows Tauri v2 Desktop Application for Kameleo Local Rust Edition.
//! Zero console window, in-process Axum REST + CDP server, native system tray,
//! single-instance guard with existing-window activation, and graceful Chroma cleanup.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kameleo_core::config::{EngineConfig, DEFAULT_HOST, DEFAULT_PORT};
use kameleo_server::updater::{spawn_replacement_exe, RestartHook, SelfMode};
use kameleo_server::{build_router, AppState};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent};
use tokio::net::TcpListener;

const WINDOW_TITLE: &str = "Kameleo 浏览器 · Rust 离线版";

#[cfg(windows)]
fn focus_existing_window() {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowTextW, IsIconic, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let mut buf = [0u16; 256];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]);
            if title == WINDOW_TITLE || title.starts_with(&format!("{WINDOW_TITLE} ")) {
                let target = lparam as *mut HWND;
                if !target.is_null() {
                    *target = hwnd;
                }
                return 0; // stop enumerating
            }
        }
        1
    }

    let mut found: HWND = std::ptr::null_mut();
    unsafe {
        EnumWindows(Some(enum_proc), (&mut found as *mut HWND) as LPARAM);
        if !found.is_null() {
            if IsIconic(found) != 0 {
                ShowWindow(found, SW_RESTORE);
            } else {
                ShowWindow(found, SW_SHOW);
            }
            SetForegroundWindow(found);
        }
    }
}

#[cfg(windows)]
struct SingleInstanceGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        unsafe {
            if !self.0.is_null() {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance_mutex() -> Option<SingleInstanceGuard> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    // Use `Local\` namespace so standard non-admin Windows users and RDP sessions never hit ACCESS_DENIED.
    let name: Vec<u16> = "Local\\KameleoLocalRustDesktopV2\0"
        .encode_utf16()
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 1, name.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        focus_existing_window();
        return None;
    }
    Some(SingleInstanceGuard(handle))
}

#[cfg(not(windows))]
fn acquire_single_instance_mutex() -> Option<()> {
    Some(())
}

#[cfg(windows)]
fn show_error_dialog(title: &str, message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let title_w: Vec<u16> = format!("{title}\0").encode_utf16().collect();
    let msg_w: Vec<u16> = format!("{message}\0").encode_utf16().collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            msg_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

#[cfg(not(windows))]
fn show_error_dialog(title: &str, message: &str) {
    eprintln!("{title}: {message}");
}

static ERROR_DIALOG_SHOWN: AtomicBool = AtomicBool::new(false);

fn show_error_dialog_once(title: &str, message: &str) {
    if !ERROR_DIALOG_SHOWN.swap(true, Ordering::SeqCst) {
        show_error_dialog(title, message);
    }
}

fn install_panic_dialog_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        prev(info);
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "未知运行时异常".to_string()
        };
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = format!(
            "Kameleo 桌面端发生未捕获异常并已终止：\n\n{payload}\n位置：{loc}\n\n若提示与 WebView2 相关，请确认系统已安装 Microsoft Edge WebView2 Runtime。"
        );
        tracing::error!("{msg}");
        let crash_dir = resolve_app_data_dir();
        let _ = fs::create_dir_all(&crash_dir);
        let log_path = crash_dir.join("desktop_crash.log");
        let _ = fs::write(log_path, &msg);
        show_error_dialog_once("Kameleo 启动 / 运行异常", &msg);
    }));
}

/// core-misc#7 (desktop side): an AllInOne exe (embedded bundle) never treats files next to itself as a
/// portable layout, so a planted `exe_dir/kernels` (e.g. in Downloads) cannot redirect the data dir and
/// no `exe_dir/data` is created there. `KAMELEO_ALLOW_EXE_DIR_OVERRIDES=1` restores the old behaviour.
/// A bundle-detection error counts as "embedded" (fail closed).
fn portable_layout_allowed(allow_env: Option<&str>, has_embedded_bundle: impl FnOnce() -> bool) -> bool {
    allow_env == Some("1") || !has_embedded_bundle()
}

fn is_portable_layout() -> Option<PathBuf> {
    let allow_env = std::env::var(kameleo_core::config::ALLOW_EXE_DIR_OVERRIDES_ENV).ok();
    let allowed = portable_layout_allowed(allow_env.as_deref(), || {
        !matches!(kameleo_core::bundle::ensure_embedded_bundle_ready(), Ok(None))
    });
    if !allowed {
        return None;
    }
    let exe = std::env::current_exe().ok()?;
    let parent = exe.parent()?;
    let portable = parent.join("data");
    if portable.exists() || parent.join("kernels").exists() {
        let _ = fs::create_dir_all(&portable);
        return Some(portable);
    }
    None
}

#[cfg(test)]
mod portable_layout_tests {
    use super::portable_layout_allowed;

    #[test]
    fn embedded_bundle_disables_portable_layout_unless_overridden() {
        assert!(portable_layout_allowed(None, || false), "plain exe keeps portable mode");
        assert!(!portable_layout_allowed(None, || true), "AllInOne exe ignores exe-dir markers");
        assert!(!portable_layout_allowed(Some("0"), || true));
        assert!(!portable_layout_allowed(Some("true"), || true), "only the exact value 1 opts in");
        assert!(portable_layout_allowed(Some("1"), || true), "explicit opt-in");
        // The (possibly slow) bundle probe is skipped when the override is set.
        assert!(portable_layout_allowed(Some("1"), || panic!("must not probe")));
    }
}

fn resolve_app_data_dir() -> PathBuf {
    if let Some(portable) = is_portable_layout() {
        return portable;
    }
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return PathBuf::from(appdata).join("KameleoLocalRust").join("data");
    }
    PathBuf::from("data")
}

fn resolve_webview2_data_dir() -> PathBuf {
    if let Some(portable) = is_portable_layout() {
        let dir = portable.join("webview2");
        let _ = fs::create_dir_all(&dir);
        return dir;
    }
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join("KameleoLocalRust").join("WebView2");
    let _ = fs::create_dir_all(&dir);
    dir
}

fn percent_encode_query_val(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn start_embedded_server(
    restart_hook: RestartHook,
    listener_shutdown: Arc<tokio::sync::Notify>,
) -> anyhow::Result<(SocketAddr, Arc<AppState>, tokio::runtime::Runtime)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("kameleo-core")
        .build()?;

    let data_dir = resolve_app_data_dir();
    let (bound_addr, state) = rt.block_on(async move {
        // Retry DEFAULT_PORT briefly (handles quick restart TIME_WAIT), then deterministic backup
        // ports 5056..=5060 before falling back to ephemeral port 0 so WebView2 localStorage stays stable.
        let mut bound_listener = None;
        for attempt in 0..3 {
            match TcpListener::bind((DEFAULT_HOST, DEFAULT_PORT)).await {
                Ok(l) => {
                    bound_listener = Some(l);
                    break;
                }
                Err(_) if attempt < 2 => {
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                }
                Err(_) => break,
            }
        }
        let listener = match bound_listener {
            Some(l) => l,
            None => {
                let mut fallback = None;
                for alt_port in (DEFAULT_PORT + 1)..=(DEFAULT_PORT + 5) {
                    if let Ok(l) = TcpListener::bind((DEFAULT_HOST, alt_port)).await {
                        fallback = Some(l);
                        break;
                    }
                }
                match fallback {
                    Some(l) => l,
                    None => TcpListener::bind((DEFAULT_HOST, 0)).await?,
                }
            }
        };
        let bound = listener.local_addr()?;
        // The data dir is the app's own choice (portable `exe_dir/data` or `%APPDATA%`), not a user setting.
        let cfg =
            EngineConfig::discover_with_app_data_dir(data_dir, Some(DEFAULT_HOST.to_string()), Some(bound.port()));
        let state = AppState::new_with_updater(cfg, SelfMode::Desktop, Some(restart_hook))?;
        kameleo_server::run_startup_maintenance(&state);
        let router = build_router(state.clone());

        tokio::spawn(async move {
            let _ = axum::serve(listener, kameleo_server::into_api_service(router))
                .with_graceful_shutdown(async move {
                    listener_shutdown.notified().await;
                })
                .await;
        });
        anyhow::Ok((bound, state))
    })?;

    Ok((bound_addr, state, rt))
}

fn main() {
    let startup_args: Vec<String> = std::env::args().collect();
    if kameleo_server::pw_bridge::should_run_pw_bridge(&startup_args) {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let code = match rt {
            Ok(rt) => match rt.block_on(kameleo_server::pw_bridge::run_pw_bridge(&startup_args)) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("pw-bridge error: {e:#}");
                    1
                }
            },
            Err(e) => {
                eprintln!("pw-bridge runtime error: {e}");
                1
            }
        };
        if code != 0 {
            std::process::exit(code);
        }
        return;
    }

    install_panic_dialog_hook();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "kameleo_server=info,kameleo_core=info".into()),
        )
        .init();

    // Prevent duplicate instances and activate existing window on re-launch.
    // Kept in a named binding so `POST /api/update/restart` drops it cleanly before spawning the new exe.
    let single_instance_guard = match acquire_single_instance_mutex() {
        Some(h) => h,
        None => return,
    };

    let restart_requested = Arc::new(AtomicBool::new(false));
    let restart_exe_slot: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
    let listener_shutdown = Arc::new(tokio::sync::Notify::new());
    let app_handle_slot: Arc<Mutex<Option<tauri::AppHandle>>> = Arc::new(Mutex::new(None));

    let rr_hook = restart_requested.clone();
    let re_hook = restart_exe_slot.clone();
    let ls_hook = listener_shutdown.clone();
    let ah_hook = app_handle_slot.clone();
    let restart_hook: RestartHook = Arc::new(move |exe_path| {
        if let Ok(mut slot) = re_hook.lock() {
            *slot = Some(exe_path);
        }
        rr_hook.store(true, Ordering::SeqCst);
        ls_hook.notify_one();
        if let Some(handle) = ah_hook.lock().ok().and_then(|g| g.clone()) {
            handle.exit(0);
        }
    });

    let (bound_addr, app_state, server_rt) =
        match start_embedded_server(restart_hook, listener_shutdown.clone()) {
        Ok(v) => v,
        Err(e) => {
            show_error_dialog_once(
                "Kameleo 启动失败",
                &format!(
                    "本地纯 Rust 引擎初始化失败：\n{e}\n\n请确认程序目录具备可读写权限（不要直接在压缩包内预览运行，请先完整解压）。"
                ),
            );
            return;
        }
    };

    let mut q_parts: Vec<String> = Vec::new();
    if app_state.strict_token_all {
        q_parts.push(format!("token={}", percent_encode_query_val(&app_state.api_token)));
    }
    if bound_addr.port() != DEFAULT_PORT {
        tracing::warn!(
            "Default port {DEFAULT_PORT} was occupied; desktop UI fell back to port {} (WebView2 localStorage uses port-scoped origin)",
            bound_addr.port()
        );
        q_parts.push(format!("portFallback=1&defaultPort={DEFAULT_PORT}"));
    }
    let ui_url = if q_parts.is_empty() {
        format!("http://{bound_addr}/")
    } else {
        format!("http://{bound_addr}/?{}", q_parts.join("&"))
    };
    let webview_dir = resolve_webview2_data_dir();
    let state_for_setup = app_state.clone();
    let state_for_events = app_state.clone();
    let rt_handle = server_rt.handle().clone();
    let rt_handle_exit = server_rt.handle().clone();
    let tray_available = Arc::new(AtomicBool::new(false));
    let tray_avail_setup = tray_available.clone();
    let tray_avail_events = tray_available.clone();

    let ah_setup = app_handle_slot.clone();
    let app = tauri::Builder::default()
        .setup(move |app| {
            if let Ok(mut slot) = ah_setup.lock() {
                *slot = Some(app.handle().clone());
            }
            let url = match ui_url.parse() {
                Ok(u) => u,
                Err(e) => {
                    show_error_dialog_once(
                        "Kameleo 窗口初始化失败",
                        &format!("内部本地地址解析失败 ({ui_url})：\n{e}"),
                    );
                    app.handle().exit(1);
                    return Ok(());
                }
            };
            let win_title = if bound_addr.port() != DEFAULT_PORT {
                format!("{WINDOW_TITLE} (备用端口 {} · 默认端口 {DEFAULT_PORT} 被占用)", bound_addr.port())
            } else {
                WINDOW_TITLE.to_string()
            };
            let main_win = match WebviewWindowBuilder::new(app, "main", WebviewUrl::External(url))
                .title(&win_title)
                .inner_size(1400.0, 860.0)
                .min_inner_size(1080.0, 680.0)
                .background_color(Color(244, 246, 250, 255))
                .data_directory(webview_dir)
                .center()
                .resizable(true)
                .build()
            {
                Ok(w) => w,
                Err(e) => {
                    show_error_dialog_once(
                        "Kameleo 窗口初始化失败",
                        &format!(
                            "无法创建桌面 WebView2 窗口（可能缺少 Microsoft Edge WebView2 Runtime 或数据目录无写入权限）：\n{e}\n\nWindows 10/11 通常已内置；若未安装，请下载安装 Microsoft Edge WebView2 Runtime 后重试。"
                        ),
                    );
                    app.handle().exit(1);
                    return Ok(());
                }
            };
            let _ = main_win.set_focus();

            // Native Windows System Tray icon & menu (non-fatal if system tray is unavailable)
            let tray_res: tauri::Result<()> = (|| {
                let item_show = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
                let item_stop_all = MenuItem::with_id(app, "stop_all", "关闭全部浏览器窗口", true, None::<&str>)?;
                let sep = PredefinedMenuItem::separator(app)?;
                let item_quit = MenuItem::with_id(app, "quit", "彻底退出 Kameleo", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&item_show, &item_stop_all, &sep, &item_quit])?;

                let st_tray = state_for_setup.clone();
                let rt_tray = rt_handle.clone();
                let mut tray_builder = TrayIconBuilder::new()
                    .menu(&menu)
                    .tooltip(format!("Kameleo 浏览器 · 本地引擎 {bound_addr}"))
                    .show_menu_on_left_click(false)
                    .on_menu_event(move |app, event| match event.id().as_ref() {
                        "show" => {
                            if let Some(w) = app.get_webview_window("main") {
                                if w.is_minimized().unwrap_or(false) {
                                    let _ = w.unminimize();
                                }
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "stop_all" => {
                            let st = st_tray.clone();
                            rt_tray.spawn(async move {
                                st.scripts.stop_all().await;
                                st.sync.stop("stop_all").await;
                                st.runtime.stop_all().await;
                            });
                        }
                        "quit" => {
                            let st = st_tray.clone();
                            rt_tray.block_on(async move {
                                st.scripts.stop_all().await;
                                st.sync.stop("quit").await;
                                st.runtime.stop_all().await;
                            });
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(w) = app.get_webview_window("main") {
                                if w.is_minimized().unwrap_or(false) {
                                    let _ = w.unminimize();
                                }
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                    });

                if let Some(icon) = app.default_window_icon() {
                    tray_builder = tray_builder.icon(icon.clone());
                }
                let _tray = tray_builder.build(app)?;
                tray_avail_setup.store(true, Ordering::Relaxed);
                Ok(())
            })();
            if let Err(e) = tray_res {
                tracing::warn!("System tray initialization skipped: {e}");
            }
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let running = state_for_events.runtime.has_active_or_starting();
                if running && tray_avail_events.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .build(tauri::generate_context!());

    let app = match app {
        Ok(a) => a,
        Err(e) => {
            show_error_dialog_once(
                "Kameleo 窗口初始化失败",
                &format!(
                    "无法创建桌面窗口（可能缺少 Microsoft Edge WebView2 Runtime）：\n{e}\n\nWindows 10/11 通常已内置；若未安装，请下载安装 Microsoft Edge WebView2 Runtime 后重试。"
                ),
            );
            drop(server_rt);
            return;
        }
    };

    let startup_exe_fallback = app_state.updater.startup_exe_path.clone();
    // Use `run_return` instead of `run`: on Windows `tao::EventLoop::run` calls `std::process::exit`
    // directly and never returns, which would skip mutex release and `spawn_replacement_exe`.
    let exit_code = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        app.run_return(move |_app_handle, event| {
            if let RunEvent::Exit = event {
                rt_handle_exit.block_on(async {
                    app_state.scripts.stop_all().await;
                    app_state.sync.stop("quit").await;
                    app_state.runtime.stop_all().await;
                });
            }
        })
    }))
    .unwrap_or(1);

    listener_shutdown.notify_one();
    drop(server_rt);
    // Explicitly release the Windows single-instance mutex BEFORE launching the updated Kameleo.exe.
    drop(single_instance_guard);

    if restart_requested.load(Ordering::SeqCst) {
        let target_exe = restart_exe_slot
            .lock()
            .ok()
            .and_then(|mut s| s.take())
            .unwrap_or(startup_exe_fallback);
        let relaunch_args: Vec<String> = std::env::args().skip(1).collect();
        tracing::info!("Spawning replacement desktop app: {}", target_exe.display());
        if let Err(e) = spawn_replacement_exe(&target_exe, &relaunch_args) {
            tracing::error!("Failed to spawn replacement desktop app {}: {e}", target_exe.display());
        }
    } else if exit_code != 0 {
        std::process::exit(exit_code);
    }
}
