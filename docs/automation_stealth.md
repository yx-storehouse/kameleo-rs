# Kameleo Local Rust Edition — 自动化与反检测隐身指南 (`v2.4.0`)

本文面向本地自动化开发者，说明 `v2.4.0` 新增的 **无端口调试通道**、**零依赖隐身 Python SDK (`kameleo_stealth.py`)**、**第三方隐身框架接入**、**Junglefox 内置 Playwright 桥接 (`--pw-bridge`)** 以及 **内置本地脚本运行器**。

---

## 1. 为什么标准 Playwright 仍可能暴露？

Chroma 158 内核本身已对 `navigator.webdriver` 与 `Error.prepareStackTrace` 等常见 CDP 侧信道做了抑制，但**客户端驱动**的行为同样会被站点风控检测：

- **标准 Playwright / Puppeteer** 连接后会主动发送 `Runtime.enable`，并在执行 `page.evaluate(...)` 时在页面上下文注入 **`UtilityScript`**，留下栈帧特征与执行上下文枚举痕迹。
- 仅靠内核补丁无法抹掉客户端主动注入的脚本或非人类直线瞬移点击。

| 方案 | 是否发送 `Runtime.enable` | 是否注入 `UtilityScript` | 额外依赖 | 适用引擎 |
|---|---|---|---|---|
| **`kameleo_stealth.py`（推荐）** | **永不发送（硬拦截）** | **否（隔离世界）** | 零（Python 3.10+ 标准库） | Chroma (CDP) / Junglefox (Juggler & 桥接) |
| **Patchright** | 否（已打补丁） | 隔离上下文 | `pip install patchright` | Chroma (CDP) |
| **rebrowser-playwright** | 可关闭（`addBinding` / `alwaysIsolated`） | 隔离上下文 | `pip install rebrowser-playwright` | Chroma (CDP) |
| **nodriver** | 按需避免 | 否 | `pip install nodriver` | Chroma (CDP) |
| **标准 Playwright (`connect_over_cdp`)** | 是 | **是（主世界可见）** | `pip install playwright` | Chroma |
| **Playwright + `--pw-bridge`** | Juggler 协议 | Juggler 隔离 | `pip install playwright` | Junglefox |

---

## 2. 无端口调试通道（`"pipe"` vs `"port"`）

`v2.4.0` 在 Windows 上默认启用 **匿名管道无端口模式（`"pipe"`）**：

- **Chroma**：使用 `--remote-debugging-pipe` + `STARTUPINFOEXW`（`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + 49 字节 `lpReserved2` FD 3/4）。引擎内部 `CdpPipeMux` 通过 `Target.attachToBrowserTarget` 为每个客户端分配独立 `DevToolsSession`，彼此会话隔离、断开自动级联 `detach`。
- **Junglefox**：使用 `-juggler-pipe`。引擎内部 `JugglerPipeMux` 缓存目标、Frame、执行上下文及 `Page.ready` 状态并按序重放，支持并发 Cookie RPC、窗口同步与 Playwright 多次重连，且启动后锁定 `userPrefs` 安全项。
- **收益**：浏览器进程树 **0 个回环 TCP 监听端口**、无 `DevToolsActivePort` 文件、免疫本机端口扫描与端口抢占。

### 2.1 配置优先级

1. **全局环境变量**（最高）：`KAMELEO_DEBUG_TRANSPORT=pipe` 或 `port`
2. **单配置字段**：`browserSettings.debugTransport` = `"pipe"` | `"port"`（留空/`null` 跟随引擎默认）
3. **平台默认**：Windows 为 **`"pipe"`**；非 Windows 为 **`"port"`**

> **安全说明**：导入外部 `.kprofile.zip` 或旧版 Workspace 时，引擎会自动剥离其中的 `browserSettings.debugTransport`，防止不可信归档将配置静默降级为 `"port"`。

### 2.2 响应字段变化与兼容回退

- `"pipe"` 模式下，启动/状态 JSON 包含 `"debugTransport": "pipe"`，并**省略** `cdpPort`、`cdpHttpUrl`、`cdpWsUrl`（统一通过引擎网关 `http://127.0.0.1:5055/cdp/{id}` 与 `ws://127.0.0.1:5055/cdp/{id}` 访问，`/json/version` 与 `/json/list` 由引擎动态合成）。
- 若老脚本强依赖浏览器直连 TCP 端口（例如 `nodriver` 直连 `host:port`），可仅为该配置设置 `browserSettings.debugTransport = "port"`，或启动引擎时设置 `KAMELEO_DEBUG_TRANSPORT=port`。

---

## 3. 零依赖隐身 Python SDK（`kameleo_stealth.py`）

- **路径**：源码仓库 `sdk/python/kameleo_stealth.py`；便携 ZIP 包 `sdk/kameleo_stealth.py`。
- **要求**：仅需 **Python 3.10+ 标准库**，**无需 `pip install`**。
- **核心原理**：
  1. 自研 RFC 6455 `RawWebSocket`（支持 4 字节 CSPRNG 掩码、126/127 扩展长度、64 MiB 帧上限、分片续帧、交错 Ping/Pong、自定义 `X-Kameleo-Token` 与 `Origin`）。
  2. `StealthCdpSession` 在 `send()` 中**硬拦截 `Runtime.enable`**。
  3. 通过 `Page.getFrameTree` + `Page.createIsolatedWorld(..., grantUniveralAccess=True)`（保留 Chromium CDP 历史拼写 `grantUniveralAccess`）创建隔离世界，并在 `contextId` 中执行 `Runtime.evaluate` / `Runtime.callFunctionOn`；页面导航或遇到 `-32000` 失效上下文时自动重建并重试一次。
  4. 拟人输入全部走浏览器原生 `Input.*` CDP 指令，DOM 侧 100% 产生 **`event.isTrusted === true`**：
     - `human_move(x, y)`：三次贝塞尔曲线 + 最小加加速度（minimum-jerk）缓动 + 轻微过冲校正 + 微抖动；
     - `human_click(selector=...)`：元素边界框内高斯随机落点 + 悬停停顿 + 按下/抬起时长随机；
     - `human_scroll(delta_y)`：分段 `mouseWheel`；
     - `human_type(text)`：ASCII/控制键走 `Input.dispatchKeyEvent`，中文 CJK / Emoji 等非 ASCII 字符自动走 `Input.insertText`。

### 快速上手示例

```python
import os
import sys

# 便携包中位于 sdk/kameleo_stealth.py；源码仓库中位于 sdk/python/kameleo_stealth.py
sys.path.insert(0, os.environ.get("KAMELEO_SDK_DIR", r".\sdk"))

from kameleo_stealth import KameleoClient

client = KameleoClient(
    base_url=os.environ.get("KAMELEO_BASE_URL", "http://127.0.0.1:5055"),
    api_token=os.environ.get("KAMELEO_API_TOKEN"),  # 严禁硬编码到仓库或命令行参数
)

profiles = client.list_profiles()
profile_id = profiles[0]["id"]
client.start_profile(profile_id)

with client.connect_cdp(profile_id) as cdp:
    cdp.navigate("https://example.com")
    print("标题:", cdp.title())

    # 在隔离世界安全执行 JS（零 Runtime.enable、零 UtilityScript）
    info = cdp.eval_isolated("({ webdriver: navigator.webdriver, ua: navigator.userAgent })")
    print("环境信息:", info)

    # 带参数安全调用（避免 CSS 选择器或字符串拼接注入）
    link_count = cdp.call_fn_isolated(
        "function(sel) { return document.querySelectorAll(sel).length; }",
        "a",
    )
    print("链接数:", link_count)

    # 拟人鼠标、滚动、打字（event.isTrusted === true）
    cdp.human_move(320, 240)
    cdp.human_scroll(260)
    # cdp.human_click(selector="#search-input")
    # cdp.human_type("Hello Kameleo 你好世界")

    png_bytes = cdp.screenshot(fmt="png")
    with open("page.png", "wb") as f:
        f.write(png_bytes)
```

> 如在内置脚本运行器中执行，可直接 `from kameleo_stealth import StealthCdpSession` 并调用 `StealthCdpSession.from_env()`（运行器已自动注入 `PYTHONPATH`、`KAMELEO_CDP_WS_URL`、`KAMELEO_API_TOKEN`）。

---

## 4. 第三方隐身框架接入配方

### 4.1 Patchright（Python）

```python
import os
from patchright.sync_api import sync_playwright

BASE = os.environ.get("KAMELEO_BASE_URL", "http://127.0.0.1:5055")
TOKEN = os.environ["KAMELEO_API_TOKEN"]
PROFILE_ID = os.environ["KAMELEO_PROFILE_ID"]

with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(
        f"{BASE}/cdp/{PROFILE_ID}",
        headers={"X-Kameleo-Token": TOKEN},
    )
    page = browser.contexts[0].pages[0]
    page.goto("https://example.com", wait_until="domcontentloaded")
    print(page.title())
    browser.close()  # 仅断开 CDP 会话，不关闭运行中的浏览器
```

### 4.2 rebrowser-playwright（Python / Node）

在启动脚本前设置环境变量关闭 `Runtime.enable`：

```powershell
$env:REBROWSER_PATCHES_RUNTIME_FIX_MODE = "addBinding"   # 或 "alwaysIsolated"
```

```python
import os
from playwright.sync_api import sync_playwright  # 已安装 rebrowser-playwright

BASE = os.environ.get("KAMELEO_BASE_URL", "http://127.0.0.1:5055")
TOKEN = os.environ["KAMELEO_API_TOKEN"]
PROFILE_ID = os.environ["KAMELEO_PROFILE_ID"]

with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(
        f"{BASE}/cdp/{PROFILE_ID}",
        headers={"X-Kameleo-Token": TOKEN},
    )
    page = browser.contexts[0].pages[0]
    print(page.evaluate("navigator.webdriver"))
    browser.close()
```

### 4.3 nodriver（Python）

`nodriver` 默认通过原生 `host:port` 连接浏览器调试端口，不携带自定义 `X-Kameleo-Token` 头：

1. 将目标配置的 `browserSettings.debugTransport` 设为 `"port"`（或在启动引擎前设置 `KAMELEO_DEBUG_TRANSPORT=port`）；
2. 调用 `POST /api/profiles/{id}/start` 读取返回的 `cdpPort`（仅 `"port"` 模式 + 回环监听时返回）；
3. 接入示例：

```python
import asyncio
import nodriver as uc

async def main(cdp_port: int):
    browser = await uc.start(host="127.0.0.1", port=cdp_port)
    tab = browser.main_tab
    await tab.get("https://example.com")
    print(await tab.evaluate("document.title"))

asyncio.run(main(cdp_port=9222))
```

> 若希望保持 `"pipe"` 无端口模式且零泄露，请优先使用 `kameleo_stealth.py` 或 `Patchright`。

---

## 5. Junglefox Playwright 接入（内置 `--pw-bridge`）

`v2.4.0` 将 Playwright 管道桥接直接内置进 `kameleo-engine.exe --pw-bridge`（静态 CRT，**无需额外 `pw-bridge.exe`**）：

- 自动扫描全部 `argv[1..]`（Playwright 会在用户 `args` **之前**自动注入 `-no-remote -wait-for-browser -foreground -profile <dir> -juggler-pipe`）；
- 读取 FD 3、写入 FD 4（Windows 优先经 `GetStartupInfoW(lpReserved2)` 提取，带 `_get_osfhandle` 回退；另提供 `--stdio` 供手工/单元测试），WS 握手成功后向 **stderr** 输出 `Juggler listening to the pipe\n`；
- **必须使用 `firefox.launch_persistent_context(..., no_viewport=True)`**：
  - 不可使用 `firefox.launch()`（Junglefox 禁止 `Browser.createBrowserContext`）；
  - 必须传 `no_viewport=True`，否则 Playwright 会发送 `Browser.setDefaultViewport` 覆盖 Kameleo 伪装的视口尺寸。
- **默认 `--keep-open`**：`ctx.close()` 时桥接器拦截 `Browser.close`（支持负数 `id` 如 `-9999`）并本地回复成功，断开后 **Junglefox 配置保持运行**，后续可再次重连；若需断开时顺带关闭浏览器，请显式传入 `--forward-close`。
- **安全限制**：
  - **严禁**通过命令行参数或 URL 查询串传递裸 Token（`--token` / `-token` / `--api-token` / `--api_token` / `--access-token` / `--auth-token` / `--kameleo-token` 以及 `?token=...`、`api_token`、`api-token`、`access_token`、`access-token`、`auth_token`、`kameleo_token`、`x-kameleo-token` 均会被直接拒绝，避免泄露到 `Win32_Process.CommandLine`）；请使用 `KAMELEO_API_TOKEN` 环境变量或 `--token-file <path>`（最大 4 KiB，拒绝控制字符）。
  - 仅允许 `ws://` / `wss://` 且路径限定为 `/playwright/{id}` 或 `/cdp/{id}`；默认仅允许回环主机（`127.0.0.0/8`、`localhost`、`[::1]`），远程目标需显式设置 `KAMELEO_PW_BRIDGE_ALLOW_REMOTE=1`。`wss://` 使用内置 `rustls`（TLS 1.2/1.3、`webpki-roots` 公共根证书库、ALPN `http/1.1`）校验服务端证书；若目标为自签名/内网证书或直连远端本地引擎，推荐先通过 SSH 本地端口转发（`ssh -L 5055:127.0.0.1:5055 ...`）再连接 `ws://127.0.0.1:5055/...`。
  - 错误日志自动脱敏 URL 查询串（`?[REDACTED]`）、Token 与用户信息，绝不回显密钥。

### 5.1 推荐写法（使用 `kameleo_stealth.py`）

```python
import os
from playwright.sync_api import sync_playwright
from kameleo_stealth import KameleoClient

client = KameleoClient.from_env()
jf_id = os.environ["KAMELEO_PROFILE_ID"]

with sync_playwright() as p:
    with client.connect_firefox_playwright(
        p,
        jf_id,
        keep_open=True,      # 设为 False 对应 --forward-close
        no_viewport=True,    # 保留 Kameleo 伪装视口
        use_token_file=False # 设为 True 则自动写临时 --token-file 并在关闭后清理
    ) as ctx:
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.goto("https://example.com", wait_until="domcontentloaded")
        print(page.title())
    # 退出 with 后自动关闭桥接并清理临时目录，Junglefox 浏览器继续运行
```

### 5.2 原生 Playwright 写法

```python
import os, shutil, tempfile
from playwright.sync_api import sync_playwright

engine_exe = os.environ["KAMELEO_ENGINE_EXE"]  # 指向 kameleo-engine.exe
ws_url = f"ws://127.0.0.1:5055/playwright/{os.environ['KAMELEO_PROFILE_ID']}"
tmp_dir = tempfile.mkdtemp(prefix="jf_pw_")
env = {**os.environ, "KAMELEO_API_TOKEN": os.environ["KAMELEO_API_TOKEN"]}

try:
    with sync_playwright() as p:
        ctx = p.firefox.launch_persistent_context(
            tmp_dir,
            executable_path=engine_exe,
            args=["--pw-bridge", ws_url, "--keep-open"],
            env=env,
            no_viewport=True,
        )
        page = ctx.pages[0]
        print(page.evaluate("navigator.userAgent"))
        ctx.close()
finally:
    shutil.rmtree(tmp_dir, ignore_errors=True)
```

> **Windows 零弹窗提示**：Playwright 内部通过 Node.js `windowsHide: true` 启动桥接进程；如自行用 Python `subprocess` 拉起 `kameleo-engine.exe --pw-bridge`，请传入 `creationflags=0x08000000`（`CREATE_NO_WINDOW`）。

---

## 6. 内置本地脚本运行器（`/api/scripts/*`）

UI 位于 **「CDP 网关」 -> 「脚本运行器」**，支持保存 Python / Node.js 脚本（内置 5 个即用模板）并对最多 64 个运行中配置并发执行（`concurrency` 1–16，`timeoutSecs` 1–3600）。

### 6.1 自动注入的子进程环境变量

所有参数均通过环境变量注入，**不会出现在子进程命令行中**：

| 变量名 | 说明 |
|---|---|
| `KAMELEO_BASE_URL` | 引擎 HTTP 根地址（如 `http://127.0.0.1:5055`） |
| `KAMELEO_API_TOKEN` | 当前会话 API Token（日志自动脱敏） |
| `KAMELEO_PROFILE_ID` | 当前目标配置 ID |
| `KAMELEO_PROFILE_NAME` | 当前目标配置名称（已剔除控制字符） |
| `KAMELEO_PROFILE_IDS` | 本次运行的全部目标 ID（逗号分隔） |
| `KAMELEO_CDP_HTTP_URL` | 目标网关 HTTP 地址（`{BASE}/cdp/{id}`） |
| `KAMELEO_CDP_WS_URL` | 目标网关 WS 地址（始终为 `ws://.../cdp/{id}`；Junglefox `--pw-bridge` 请由 `KAMELEO_BASE_URL` 与 `KAMELEO_PROFILE_ID` 拼接 `ws://.../playwright/{id}`，或直接调用 `KameleoClient.from_env().connect_firefox_playwright(...)`） |
| `KAMELEO_PROTOCOL` | 自动化协议：`cdp`（Chroma）或 `juggler`（Junglefox） |
| `KAMELEO_DEBUG_TRANSPORT` | 当前调试传输：`pipe` 或 `port` |
| `KAMELEO_ENGINE_EXE` | `kameleo-engine.exe` 绝对路径（供 `--pw-bridge` 直接使用） |
| `KAMELEO_SDK_DIR` | 可信 `sdk/` 目录路径（存在时注入） |
| `PYTHONPATH` | Python 运行时自动前置 `KAMELEO_SDK_DIR`，可直接 `import kameleo_stealth` |
| `PYTHONIOENCODING` / `PYTHONUTF8` | 固定为 `utf-8` / `1`，防止 Windows GBK 乱码 |

### 6.2 安全规则与限额

- **强制鉴权**：所有 `/api/scripts/*` 接口强制校验 `X-Kameleo-Token`（`token_always_required = true`），返回 `Cache-Control: no-store`，严格校验 `Host` / `Origin` / `Referer` / `Sec-Fetch-Site`。
- **远程默认关闭**：当引擎绑定非回环地址（如 `0.0.0.0`）时，脚本运行器默认 fail-closed 返回 `403 script_runner_disabled_remote`；仅在显式指定 `--allow-remote-scripts` 或 `KAMELEO_ALLOW_REMOTE_SCRIPTS=1` 后才启用。
- **跨块 Token 脱敏**：内置滑动窗口 `TokenRedactor` 在写入日志环形缓冲前，同时替换 **原始 Token** 与常见 URL 编码变体（RFC 3986、Python `urllib.parse.quote`、WHATWG `application/x-www-form-urlencoded` / `URLSearchParams`（含 `~` -> `%7E`/`%7e`、`*` 保留与 `+` 空格）、JS `encodeURIComponent` / `encodeURI` 的大小写十六进制形式）为 `[REDACTED_TOKEN]`（即使被拆分在相邻 `stdout`/`stderr` 读取块边界也能完整拦截）。
- **临时目录与进程树隔离**：脚本落地在 `data\.script_tmp\<runId>\`，强制仅当前用户 + SYSTEM 的受保护 DACL 并拒绝符号链接/重解析点；每个目标进程独立加入 `KillOnCloseJob` 且带 `CREATE_NO_WINDOW`，超时、手动停止或引擎退出时自动终止整个子孙进程树并清理临时目录。
- **容量上限**：单脚本代码 <= `512 KiB`（请求体 <= `1 MiB`）、最多保存 `500` 条脚本、最多 `8` 个并发运行批次（保留最近 `50` 条历史）；日志单目标上限 `512 KiB`、单次运行总上限 `2 MiB`。
