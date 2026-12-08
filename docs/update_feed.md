# Kameleo 在线更新源打包与部署指南（v2.2.0）

Kameleo Local Rust Edition v2.2.0 支持**通用静态 HTTP/HTTPS 模块化在线更新**。你只需把 `manifest.json`（及可选签名 `manifest.json.sig`）和对应组件文件放到任意静态文件服务上即可分发更新，支持以下 5 个独立组件：

| 组件键 | 说明 | 支持格式 | 单文件上限 |
| --- | --- | --- | --- |
| `app` | `Kameleo.exe` 桌面主程序 | `raw` / `zip` | 256 MiB |
| `engine` | `kameleo-engine.exe` 独立无头引擎 | `raw` / `zip` | 256 MiB |
| `cdb` | `c.db` 指纹硬件库 | `zip`（默认）/ `raw` / `7z` | 256 MiB |
| `chroma` | Chromium 内核（`kernels/chroma-*`） | `zip`（默认）/ `7z` | 1536 MiB |
| `junglefox` | Firefox/Junglefox 内核（`kernels/junglefox-*`） | `zip`（默认）/ `7z` | 1536 MiB |

打包脚本 [`scripts/make_update_feed.py`](../scripts/make_update_feed.py) 仅依赖 **Python 3.10+ 标准库**（内置纯 Python RFC 8032 Ed25519 签名与严格验签，无需 `pip install` 任何第三方包）。

---

## 1. 首次生成 Ed25519 签名密钥对（可选，强烈推荐）

只需执行一次，将私钥保存在**仓库目录之外**的安全位置（例如 `D:\secrets\`）：

```powershell
python scripts/make_update_feed.py keygen `
  --out-priv D:\secrets\kameleo-release.priv `
  --out-pub  D:\secrets\kameleo-release.pub
```

输出说明：
- `kameleo-release.priv`：64 位小写十六进制（32 字节 Ed25519 种子私钥）。
- `kameleo-release.pub`：64 位小写十六进制公钥，用于填入客户端「系统设置 → 在线更新 → Ed25519 公钥」。
- 默认拒绝覆盖已有密钥；确实需要轮换时才加 `--force`。

> **安全警告**：**切勿**将 `.priv` 私钥提交到 Git 仓库、上传到对象存储/静态服务器，或与安装包一起分发！若使用明文 `http://`（如局域网/NAS）分发，务必配置 Ed25519 公钥。

---

## 2. 打包更新源（`build`）

默认生成的 `manifest.json` 使用**相对路径**（如 `"url": "Kameleo.exe"`），整个 `feed/` 目录可原样上传到任意域名或子路径，无需写死 URL（如需绝对前缀可加 `--base-url https://cdn.example.com/kameleo`）。

### 2.1 全量打包（主程序 + 引擎 + c.db + 最高版本内核）

从便携运行目录（包含 `Kameleo.exe`、`kameleo-engine.exe`、`c.db`、`kernels/`）自动识别各组件并自动挑选版本号最高的 `chroma-*` 与 `junglefox-*`：

```powershell
python scripts/make_update_feed.py build `
  --out D:\release\feed `
  --runtime-dir dist\Kameleo-Portable-Win64 `
  --cargo-toml Cargo.toml `
  --cdb-version 2026.12.09 `
  --min-app-version 2.2.0 `
  --notes "v2.2.0 首个支持模块化在线更新版本" `
  --priv D:\secrets\kameleo-release.priv
```

说明：
- 版本号自动识别：`app`/`engine` 可通过 `--cargo-toml` 或 `--app-version 2.2.0` 指定；`cdb` 依次读取 `--cdb-version`、`c.db.ver` 或文件修改日期（`YYYY.MM.DD`）；`chroma` 自动读取 `browser/<ver>.manifest`；`junglefox` 自动读取 `browser/application.ini` 中的 `Version=`。
- 打包内核目录时会自动跳过 `.log` / `.log.*` / `.dmp` / `.tmp` / 缓存目录（`Cache`、`cache2`、`GPUCache` 等）及符号链接/目录联接。
- 内核默认输出 `.zip`（零外部依赖）；若本机已安装 7-Zip（体积更小），可加 `--kernel-format 7z`（必要时指定 `--sevenz "C:\Program Files\7-Zip\7z.exe"`），或使用 `--kernel-format auto`。
- 如需压缩可执行文件，可加 `--compress-exe zip`（默认 `raw`）。

### 2.2 日常增量更新（仅更新 `Kameleo.exe` / `kameleo-engine.exe`）

日常修复 Bug 只需重新打包 `app` 和 `engine`，并用 `--merge-existing` **原样保留**旧 `manifest.json` 中的 `cdb`、`chroma`、`junglefox` 条目：

```powershell
python scripts/make_update_feed.py build `
  --out D:\release\feed `
  --only app,engine `
  --app dist\Kameleo.exe `
  --engine dist\kameleo-engine.exe `
  --app-version 2.2.1 `
  --notes "修复桌面端小问题" `
  --merge-existing D:\release\feed\manifest.json `
  --priv D:\secrets\kameleo-release.priv
```

如果只改了桌面端，将 `--only app,engine` 改为 `--only app` 并只传 `--app` 即可。

### 2.3 单独更新内核或 `c.db`

```powershell
# 仅更新 Chroma 内核（从目录打包；若已有 .7z/.zip 可改用 --chroma-archive）
python scripts/make_update_feed.py build `
  --out D:\release\feed `
  --only chroma `
  --chroma-dir D:\kernels\chroma-159-win-x64-2026_12_09 `
  --kernel-format 7z `
  --min-app-version 2.2.0 `
  --merge-existing D:\release\feed\manifest.json `
  --notes "升级 Chroma 内核至 159" `
  --priv D:\secrets\kameleo-release.priv

# 仅更新 Junglefox 内核与 c.db
python scripts/make_update_feed.py build `
  --out D:\release\feed `
  --only junglefox,cdb `
  --junglefox-archive D:\kernels\junglefox-159.7z `
  --junglefox-version 159.0.1 `
  --cdb D:\runtime\c.db `
  --cdb-version 2026.12.15 `
  --merge-existing D:\release\feed\manifest.json `
  --priv D:\secrets\kameleo-release.priv
```

---

## 3. 上传前本地校验与手动补签

```powershell
# 校验 Ed25519 签名 + manifest schema + 所有本地相对文件的大小与 SHA-256
python scripts/make_update_feed.py verify `
  --manifest D:\release\feed\manifest.json `
  --pub D:\secrets\kameleo-release.pub `
  --check-files
```

如果未启用签名，可用 `--no-sig --check-files` 仅校验 schema 与文件哈希。若手工编辑了 `manifest.json`，必须重新签名（签名针对**精确原始字节**，请保持 UTF-8 且 LF 换行）：

```powershell
python scripts/make_update_feed.py sign `
  --manifest D:\release\feed\manifest.json `
  --priv D:\secrets\kameleo-release.priv
```

> `verify` 与 Kameleo 客户端均兼容 3 种 `.sig` 格式（128 位十六进制、64 字节标准 Base64、64 字节原始二进制）以及 2 种公钥格式（64 位十六进制、32 字节标准 Base64）；`make_update_feed.py` 默认输出 128 位小写十六进制 + `\n`。

---

## 4. 上传与托管示例

**推荐上传顺序**：**先**上传本次 `[NEW ]` 的二进制/压缩包文件，**最后**上传 `manifest.json.sig` 和 `manifest.json`，避免客户端在上传中途拉到指向缺失文件的新清单。同时建议为 `manifest.json` 和 `manifest.json.sig` 设置 `Cache-Control: no-cache`（或短缓存）。

### 4.1 Cloudflare R2 / 阿里云 OSS / 腾讯云 COS

- **Cloudflare R2**（`rclone` 或 `wrangler`）：将 `D:\release\feed\` 同步到 Bucket 的 `kameleo/` 前缀，绑定自定义 HTTPS 域名，得到 `https://updates.example.com/kameleo/manifest.json`。
- **阿里云 OSS**（`ossutil`）：
  ```powershell
  ossutil cp -r -u D:\release\feed\ oss://my-bucket/kameleo/ --exclude "manifest.json*"
  ossutil cp -f D:\release\feed\manifest.json.sig oss://my-bucket/kameleo/ --meta Cache-Control:no-cache
  ossutil cp -f D:\release\feed\manifest.json     oss://my-bucket/kameleo/ --meta Cache-Control:no-cache
  ```
- **腾讯云 COS**（`coscli`）：
  ```powershell
  coscli sync D:\release\feed\ cos://my-bucket/kameleo/ --exclude "manifest\.json.*"
  coscli cp D:\release\feed\manifest.json.sig cos://my-bucket/kameleo/manifest.json.sig --meta Cache-Control:no-cache
  coscli cp D:\release\feed\manifest.json     cos://my-bucket/kameleo/manifest.json     --meta Cache-Control:no-cache
  ```
- 若需私有访问控制，可在 CDN / Cloudflare Worker / 反向代理层校验 `Authorization: Bearer <token>`（客户端跨源重定向时会自动剥离 `Authorization` 头，且禁止 `https -> http` 降级重定向）。

### 4.2 Nginx（含可选 Bearer Token 鉴权）

```nginx
server {
    listen 443 ssl http2;
    server_name updates.example.com;

    ssl_certificate     /etc/nginx/ssl/fullchain.pem;
    ssl_certificate_key /etc/nginx/ssl/privkey.pem;

    location /kameleo/ {
        alias /var/www/kameleo-feed/;
        autoindex off;

        # 可选：启用私有 Bearer Token 鉴权（请替换为随机高强度令牌）
        if ($http_authorization != "Bearer REPLACE_WITH_YOUR_SECRET_TOKEN") {
            return 401;
        }

        location ~* \.json(\.sig)?$ {
            add_header Cache-Control "no-cache, no-store, must-revalidate";
        }
    }
}
```

### 4.3 本机 / 局域网快速测试（Python HTTP Server）

```powershell
python -m http.server 8080 --bind 127.0.0.1 --directory D:\release\feed
```

测试地址为 `http://127.0.0.1:8080/manifest.json`（需在客户端勾选「允许 HTTP 明文源」）。

---

## 5. 在 Kameleo 客户端中配置

打开 Kameleo → **系统设置 → 「在线更新」** 卡片：

1. **更新源 URL**：粘贴 `manifest.json` 完整地址，例如：
   `https://updates.example.com/kameleo/manifest.json`
   （留空保存即保持完全离线，不发起任何网络请求。）
2. **访问令牌（可选）**：若服务端启用了 Bearer Token 鉴权，填入令牌文本（无需手写 `Bearer ` 前缀）。保存后会通过 Windows DPAPI 加密写入 `<data_dir>/updater_token.bin`，界面不会回显明文；也可改用环境变量 `KAMELEO_UPDATER_TOKEN`。
3. **Ed25519 公钥（可选，强烈推荐）**：粘贴 `kameleo-release.pub` 中的 **64 位十六进制公钥**（或 32 字节标准 Base64）。填写后每次检查与安装都会强制拉取 `<manifestUrl>.sig` 并执行严格 RFC 8032 验签；留空则仅校验各组件 SHA-256。
4. **下载路线**：选择 `跟随系统代理`（默认）或 `直连`。
5. **允许 HTTP 明文源**：仅在使用 `http://127.0.0.1` 或局域网/NAS 明文源时勾选，生产环境请使用 `https://`。
6. **启动时自动检查更新**：按需勾选（仅在已填写更新源 URL 时静默检查）。
7. 点击 **「保存配置」** → **「检查更新」**，即可按需更新单个组件；`app` / `engine` / `cdb` 更新后支持一键 **「回退」**，`chroma` / `junglefox` 并行安装到新目录，旧内核可在 **「内核管理」** 页面删除。
