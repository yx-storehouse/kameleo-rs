# Kameleo Local Rust Edition (`kameleo-rs`) v2.4.2

**100% Pure Rust** 本地离线防指纹浏览器桌面客户端与控制面（零外部 `proxy.exe`、零 `7z.exe`、零云端账号校验、无并发上限、不依赖原版 Kameleo 安装目录），内置 `c.db` 777 真实硬件指纹库解析与 **Chroma 158 + Junglefox 158** 双引擎防指纹内核编排，采用 **Roxy 01 浅色 / 护眼柔暗 / 深邃极夜** 三主题原生 Web UI 与静态链接 CRT（`+crt-static`，零 `VCRUNTIME140.dll` 依赖）。

> 仓库仅包含干净源码与自动化测试套件，不含 `c.db` 与浏览器内核二进制文件。完整双内核便携版请直接前往 GitHub Releases 下载，或配合已解压的便携目录使用 `build_portable.ps1` 一键重打包，详见 [源码二次开发说明.md](源码二次开发说明.md)。

---

## 核心特性

- **100% 纯 Rust 4-Crate 工作区**：静态 CRT 编译（无 VC++ 运行库依赖），无命令行黑框（`WINDOWS_GUI`），原生系统托盘、单实例防多开唤起（保持最大化状态）、Windows JobObject 随退出自动回收子进程，全流程原子锁序防护（`starting -> mutating -> stopping -> running`）。
- **双引擎深度防指纹一致性（Chroma 158 + Junglefox 158）**：
  - 支持 Windows 10/11、macOS（含 Safari 27、Retina DPR=2.0 / 30-bit 色深 / Apple Silicon & Intel 架构联动）、Linux、Android Mobile 与 iOS 指纹一致性（UA-Reduction + Client Hints + Touch）。
  - 完整对齐 Chromium 158 GREASE 算法、HTTP/3 QUIC over SOCKS5 UDP、真实 GPU/WebGPU PCI 设备 ID、按 OS 与系统版本隔离的字体与语音列表、Canvas / Audio / WebGL 跨重载确定性噪声，覆盖 Window / Worker / SharedWorker / ServiceWorker / Iframe 全上下文；Junglefox 强制启用 `file://` SOP 与扩展签名校验。
- **纯 Rust 异步代理与防泄露**：
  - 原生支持 HTTP / HTTPS / SOCKS5（TCP + RFC 1928 UDP Associate，含账号/密码及纯密码认证）与 SSH 隧道（`russh` + `known_hosts` TOFU/严格模式防 MITM），支持 HTTPS-only 代理出口 GeoIP 自动同步时区 / 语言 / 经纬度 / WebRTC。
  - 硬锁远程 DNS（`--host-resolver-rules`）、按安全真值表控制 QUIC、WebRTC 无法通过代理 UDP 时自动回环黑洞隔离（零直连 STUN 泄露），代理配置不全或 GeoIP 不可达时自动 fail-closed 拦截。
- **日常管理与自动化**：
  - SQLite WAL 高并发持久化、Windows DPAPI + AES-256-GCM (v24) 与 Firefox `moz_cookies` 离线/在线 Cookie 双向读写（支持全新未启动窗口离线预导入并在首次打开即生效）、`.kprofile.zip` 瘦身导入导出（自动剔除一次性缓存、危险启动参数、浏览器敏感状态文件并防 Zip Slip）。
  - 完整本地 HTTP REST API 与 WebSocket `/cdp/{id}` 反向代理（严格 CSP `script-src 'self'` + Host/Origin/Referer 校验 + `KAMELEO_API_TOKEN` 强鉴权），原生对接 Playwright / Puppeteer / Juggler。
- **多窗口高效协作（v2.3.0）**：
  - **SQLite 非敏感 UI 状态持久化（`/api/ui-state`）**：基于 WAL + `BEGIN IMMEDIATE` + 乐观并发 CAS（`baseVersion` / `baseRev` / 独立 `epoch`）跨浏览器/跨端口共享分组、主题、标签配色、代理池与账号非敏感元数据；客户端与服务端双重密钥守卫强制拦截密码、2FA、刷新链接、`otpauth://` 等敏感字段（密钥仅存于 DPAPI 加密 `vault.bin`）。
  - **纯 Rust Win32 一键窗口排列与聚焦（`/api/windows/*`）**：Per-Monitor V2 DPI 感知、DWM 隐形边框阴影补偿、自动排除无头与辅助窗口，支持自动网格 / 横向并排 / 纵向堆叠 / 阶梯层叠与多显示器选择。
  - **混合式抗检测多窗键鼠群控同步（`/api/sync/*`）**：主控端采用无锁 Win32 `WH_MOUSE_LL`/`WH_KEYBOARD_LL` 低级钩子（仅捕获前台主控内容视口、跳过注入标志、`Ctrl+Alt+Shift+S` 紧急停止 / `P` 暂停），从控端经由持久 CDP / Juggler WebSocket 原生分发（**零 JS 注入、零 `Runtime.enable`**，保证 `isTrusted === true`），支持跨分辨率归一化映射、Juggler 修饰键映射、成对按下/抬起坐标抖动、随机延迟、移动合并及 URL/标签页/CJK IME 文本广播。
- **自动化、隐身 SDK 与无端口调试通道（v2.4.0）**：
  - **无端口 Debug Pipe 传输（Windows 默认 `"pipe"`）**：Chroma 158（`--remote-debugging-pipe`）与 Junglefox 158（`-juggler-pipe`）通过 Win32 `STARTUPINFOEXW`（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + 49 字节 MSVC CRT `lpReserved2` FD 3/4 + `CREATE_SUSPENDED` + `KillOnCloseJob`）启动，**零监听 TCP 端口**、无 `DevToolsActivePort`；Chroma 经 `Target.attachToBrowserTarget` 实现多客户端会话隔离（跨会话访问拒绝 `-32001`），Junglefox 经 `JugglerPipeMux` 影子状态缓存与 `Page.ready` 重放支持安全重连与并发控制。支持按窗口 `browserSettings.debugTransport`（`"pipe"` / `"port"`，不可信 `.kprofile.zip` 导入自动剥离）与 `KAMELEO_DEBUG_TRANSPORT` 全局覆盖，`/cdp/{id}/json/version` 与 `/json/list` 在 Pipe 模式下自动合成，多窗同步 `window_sync` 无缝复用 `BrowserChannel`。
  - **内置 Junglefox Playwright 管道桥（`kameleo-engine.exe --pw-bridge`）**：免额外 `pw-bridge.exe`，支持全参数扫描、`--keep-open` 默认保活（关闭 Playwright 保持浏览器运行）、`--forward-close`、`ws://` / `wss://`（`rustls` + `webpki-roots`）、`--token-file` / `KAMELEO_API_TOKEN` 鉴权（拒绝明文 `--token` 参数、`?token=` 查询参数与非回环目标），配合 `/playwright/{id}` 同源强守卫别名路由原生对接 `firefox.launch_persistent_context(..., no_viewport=True)`。
  - **内置本地脚本运行器（`/api/scripts/*`）**：SQLite WAL 持久化脚本管理（500 条 / 512 KiB 上限）与 5 套内置启动模板，支持 Python / Node 运行时自动探测（过滤 WindowsApps 占位符）、属主专用 DACL 临时目录（`data\.script_tmp\<runId>`，禁止重解析点，启动与结束自动清理）、每目标独立 `KillOnCloseJob` 进程树超时/取消回收、跨块边界 `TokenRedactor` 原始与 URL 编码令牌脱敏、增量 `?since=<seq>` 日志轮询，以及强制令牌鉴权与非回环绑定默认禁用（`403 script_runner_disabled_remote`，需显式 `--allow-remote-scripts` 或 `KAMELEO_ALLOW_REMOTE_SCRIPTS=1`）。
  - **零依赖隐身 Python SDK 与指南**：纯标准库 `sdk/python/kameleo_stealth.py`（便携包位于 `sdk/kameleo_stealth.py`，全程不调用 `Runtime.enable`，基于隔离世界 `Page.createIsolatedWorld` 与拟人三次贝塞尔键鼠输入保持 `isTrusted === true`），配套 Roxy UI 「CDP 网关」6 语言示例 + 脚本工作台，详见 [docs/automation_stealth.md](docs/automation_stealth.md)。
- **模块化在线更新（默认完全离线）**：
  - 未配置更新源 URL 时保持 100% 离线、零外联；支持任意静态 HTTP/HTTPS `manifest.json` 托管（Cloudflare R2 / 阿里云 OSS / 腾讯云 COS / Nginx / 局域网 NAS），按组件独立更新 `Kameleo.exe`（`app`）、`kameleo-engine.exe`（`engine`）、`c.db`（热重载缓存并维护 `c.db.ver`）、`chroma` 与 `junglefox` 内核（并排安装 + 安全删除旧内核）。
  - 强制下载字节数与 SHA-256 校验、可选 RFC 8032 Ed25519 `manifest.json.sig` 验签、Windows DPAPI 加密保存可选 Bearer Token（`updater_token.bin`，支持 `KAMELEO_UPDATER_TOKEN` 环境变量回退）、跨源重定向剥离 `Authorization` 与 `https -> http` 降级拦截、复用系统代理路由（`auto` / `direct`），以及原子替换 `.old` / `.bak` 一键回退。
  - 配套零依赖 Python 打包签名工具 `scripts/make_update_feed.py`（详见 [docs/update_feed.md](docs/update_feed.md)）。

---

## 仓库目录结构

```text
kameleo-rs/
├── Cargo.toml / Cargo.lock      # 4-Crate Cargo Workspace (opt-level=3, LTO, strip)
├── .cargo/config.toml           # +crt-static 静态链接配置
├── build_portable.ps1           # 一键编译 & 组装干净便携版 ZIP / 单文件 AllInOne 脚本
├── start_kameleo_rust.bat       # 本地绿色目录快捷启动脚本
├── 源码二次开发说明.md           # 二次开发、改 UI 与重新打包指南
├── ui/                          # Roxy 01 原生零依赖前端（rust-embed 编译期直嵌）
├── sdk/
│   └── python/kameleo_stealth.py # 零依赖 Python 3.10+ 隐身 CDP / Juggler / pw-bridge SDK
├── scripts/
│   └── make_update_feed.py      # 零依赖更新源打包 & RFC 8032 Ed25519 签名校验 CLI
├── docs/
│   ├── automation_stealth.md    # 无端口调试通道、隐身 SDK、pw-bridge 与脚本运行器指南
│   └── update_feed.md           # 模块化在线更新源托管与发布指南
├── crates/
│   ├── kameleo-core/            # 核心引擎：c.db 解密、指纹池、SQLite、DPAPI/Firefox Cookie、Chroma+Junglefox 生命周期、单文件 Overlay 打包
│   ├── kameleo-proxy/           # 纯 Rust 异步中继：SOCKS5 (TCP+UDP) / HTTP+TLS / SSH (russh+TOFU) 与 HTTPS GeoIP 探针
│   ├── kameleo-server/          # Axum REST + WebSocket /cdp/{id} 反向代理 + 前端静态资源托管
│   └── kameleo-desktop/         # Tauri v2 + WebView2 原生 Windows 桌面壳
└── tests/                       # 端到端回归、零泄露审计、红队对抗、UI Playwright 对抗与洁净电脑便携验证套件
```

---

## 快速编译、测试与打包（Windows x64）

需安装 Visual Studio 2022 Build Tools（C++ 桌面开发）与 Rust 1.85+（`stable-x86_64-pc-windows-msvc`）：

```powershell
# 1. 运行全部 Rust 单元测试（561 项：kameleo-core 279 / kameleo-server 223 / kameleo-proxy 58 / kameleo-desktop 1）
cargo test --workspace

# 2. 编译静态 CRT Release（产出 target\release\Kameleo.exe 与 kameleo-engine.exe）
cargo build --release --workspace

# 3. 结合已有便携目录（含 c.db 和 kernels\）一键刷新并重新打包洁净便携 ZIP
.\build_portable.ps1 -RuntimeDir "D:\path\to\Kameleo-Portable-Win64" -PackZip

# 4. 运行端到端、UI 对抗与红队安全测试套件（需 Python 3.10+ 及 Playwright）
python tests\test_v211_full_audit_fixes.py
python tests\test_ui_adversarial.py
python tests\test_p0_p1_audit_fixes.py
python tests\regression_audit_fixes.py
python tests\audit_leaks_and_parity.py
python tests\redteam_adversarial.py
python tests\redteam_round2.py
python tests\test_v550_upgrade.py
python tests\test_v215_vault_rev.py
python tests\test_v215_system_proxy_schemes.py
python tests\test_v220_updater.py
python tests\test_v220_feed_tool.py
python tests\test_v230_ui_state.py
python tests\test_v230_windows_sync.py
python tests\test_v230_ui_stage1.py
python tests\test_v240_sdk.py
python tests\test_v240_stage2.py
python tests\e2e_rust_server.py
```

---

## 无头自动化服务（可选）

```powershell
# 启动纯无头 REST + CDP 服务（默认 http://127.0.0.1:5055）
.\kameleo-engine.exe --headless-server --port 5055
```

每个运行中的窗口均提供标准 CDP 接入点 `http://127.0.0.1:5055/cdp/<profile-id>`（默认无端口 Pipe 传输），可直接供 `playwright.chromium.connect_over_cdp(...)`、`sdk/python/kameleo_stealth.py` 或 Junglefox `kameleo-engine.exe --pw-bridge ws://127.0.0.1:5055/playwright/<profile-id>` 连接。非回环绑定时若需开启脚本运行器，可追加 `--allow-remote-scripts`。
