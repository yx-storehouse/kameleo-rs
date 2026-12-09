//! Standalone single-binary Kameleo Local Rust Engine (`kameleo-engine.exe`).

use std::env;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kameleo_core::config::{EngineConfig, DEFAULT_HOST, DEFAULT_PORT};
use kameleo_server::updater::{spawn_replacement_exe, SelfMode};
use kameleo_server::{build_router, AppState};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::info;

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

fn open_desktop_window(url: &str) {
    let candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ];
    for exe in candidates {
        if PathBuf::from(exe).exists() {
            let _ = Command::new(exe)
                .args([
                    &format!("--app={url}"),
                    "--window-size=1400,880",
                    "--no-first-run",
                ])
                .spawn();
            return;
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().collect();
    if kameleo_server::pw_bridge::should_run_pw_bridge(&args) {
        return kameleo_server::pw_bridge::run_pw_bridge(&args).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "kameleo_engine=info,kameleo_server=info,kameleo_core=info".into()),
        )
        .init();

    let mut host = DEFAULT_HOST.to_string();
    let mut port = DEFAULT_PORT;
    let mut data_dir: Option<PathBuf> = None;
    let mut open_app = false;
    let mut allow_remote_scripts = false;

    if args.get(1).map(|s| s.as_str()) == Some("--pack-bundle") {
        // Usage: kameleo-engine.exe --pack-bundle <base_exe> <out_exe> <c_db> <kernel_dir> [zstd_level] [extra_kernel_dir...]
        if args.len() < 6 {
            anyhow::bail!(
                "Usage: --pack-bundle <base_exe> <out_exe> <c_db> <kernel_dir> [zstd_level] [extra_kernel_dir...]"
            );
        }
        let base_exe = PathBuf::from(&args[2]);
        let out_exe = PathBuf::from(&args[3]);
        let c_db = PathBuf::from(&args[4]);
        let mut kernel_dirs = vec![PathBuf::from(&args[5])];
        let mut level: i32 = 6;
        if let Some(a6) = args.get(6) {
            if let Ok(parsed) = a6.parse::<i32>() {
                level = parsed;
                for extra in args.iter().skip(7) {
                    if !extra.trim().is_empty() {
                        kernel_dirs.push(PathBuf::from(extra));
                    }
                }
            } else {
                for extra in args.iter().skip(6) {
                    if !extra.trim().is_empty() {
                        kernel_dirs.push(PathBuf::from(extra));
                    }
                }
            }
        }
        let kernel_refs: Vec<&std::path::Path> = kernel_dirs.iter().map(|p| p.as_path()).collect();
        let t0 = std::time::Instant::now();
        let (payload_len, total_len) = kameleo_core::bundle::pack_all_in_one_exe_kernels(
            &base_exe,
            &out_exe,
            Some(c_db.as_path()),
            &kernel_refs,
            level,
        )?;
        println!(
            "Packed {} ({} kernel(s)) in {:.2}s (embedded payload={:.2} MB, total exe={:.2} MB)",
            out_exe.display(),
            kernel_refs.len(),
            t0.elapsed().as_secs_f64(),
            payload_len as f64 / (1024.0 * 1024.0),
            total_len as f64 / (1024.0 * 1024.0),
        );
        return Ok(());
    }
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--host" if i + 1 < args.len() => {
                host = args[i + 1].clone();
                i += 2;
            }
            "--port" if i + 1 < args.len() => {
                port = args[i + 1]
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("Invalid --port value: '{}' (expected 0..=65535)", args[i + 1]))?;
                i += 2;
            }
            "--data-dir" if i + 1 < args.len() => {
                data_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--open-app" => {
                open_app = true;
                i += 1;
            }
            "--headless-server" => {
                open_app = false;
                i += 1;
            }
            "--allow-remote-scripts" => {
                allow_remote_scripts = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let restart_requested = Arc::new(AtomicBool::new(false));
    let restart_exe_slot: Arc<Mutex<Option<PathBuf>>> = Arc::new(Mutex::new(None));
    let shutdown_notify = Arc::new(Notify::new());
    let rr_hook = restart_requested.clone();
    let re_hook = restart_exe_slot.clone();
    let sn_hook = shutdown_notify.clone();
    let restart_hook: kameleo_server::updater::RestartHook = Arc::new(move |exe_path| {
        if let Ok(mut slot) = re_hook.lock() {
            *slot = Some(exe_path);
        }
        rr_hook.store(true, Ordering::SeqCst);
        sn_hook.notify_one();
    });

    // Bind BEFORE creating AppState so `--port 0` resolves the actual listening port for Origin/Host security checks!
    let listener = TcpListener::bind((host.as_str(), port)).await?;
    let bound = listener.local_addr()?;
    let cfg = EngineConfig::discover(None, data_dir, Some(host.clone()), Some(bound.port()));
    let state = AppState::new_with_options(
        cfg.clone(),
        SelfMode::Engine,
        Some(restart_hook),
        allow_remote_scripts,
    )?;
    kameleo_server::run_startup_maintenance(&state);
    let router = build_router(state.clone());
    let url = format!("http://{bound}");
    info!("Kameleo Local Rust Engine listening on {url}");
    info!(
        "c.db={} | proxy.exe={} | kernels={}",
        cfg.has_cdb(),
        cfg.has_proxy_exe(),
        kameleo_core::kernel_mgr::list_installed_kernels(&cfg).len()
    );

    if open_app {
        let open_host = if bound.ip().is_unspecified() {
            if bound.is_ipv6() {
                "[::1]".to_string()
            } else {
                "127.0.0.1".to_string()
            }
        } else if bound.is_ipv6() {
            format!("[{}]", bound.ip())
        } else {
            bound.ip().to_string()
        };
        let open_url = if state.strict_token_all {
            format!(
                "http://{open_host}:{}/?token={}",
                bound.port(),
                percent_encode_query_val(&state.api_token)
            )
        } else {
            format!("http://{open_host}:{}/", bound.port())
        };
        open_desktop_window(&open_url);
    }

    let scripts = state.scripts.clone();
    let runtime = state.runtime.clone();
    let sync = state.sync.clone();
    let sn_wait = shutdown_notify.clone();
    axum::serve(listener, kameleo_server::into_api_service(router))
        .with_graceful_shutdown(async move {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Shutting down... gracefully closing all running browser instances");
                }
                _ = sn_wait.notified() => {
                    info!("Restart requested by online updater; closing listener and stopping browser instances");
                }
            }
            scripts.stop_all().await;
            sync.stop("shutdown").await;
            runtime.stop_all().await;
        })
        .await?;

    if restart_requested.load(Ordering::SeqCst) {
        let target_exe = restart_exe_slot
            .lock()
            .ok()
            .and_then(|mut s| s.take())
            .unwrap_or_else(|| state.updater.startup_exe_path.clone());
        let mut relaunch_args: Vec<String> = args.iter().skip(1).cloned().collect();
        // If started with ephemeral `--port 0`, re-bind the previously active port so callers polling `/api/health` reconnect.
        let mut idx = 0;
        while idx + 1 < relaunch_args.len() {
            if relaunch_args[idx] == "--port" && relaunch_args[idx + 1] == "0" {
                relaunch_args[idx + 1] = bound.port().to_string();
                break;
            }
            idx += 1;
        }
        info!("Spawning replacement engine: {}", target_exe.display());
        if let Err(e) = spawn_replacement_exe(&target_exe, &relaunch_args) {
            tracing::error!("Failed to spawn replacement engine {}: {e}", target_exe.display());
        }
    }

    Ok(())
}
