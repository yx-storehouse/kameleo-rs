#!/usr/bin/env python3
"""Deep full-page extractor for CreepJS, IPhey, Pixelscan, DeviceAndBrowserInfo, and Sannysoft."""

from __future__ import annotations

import base64
import json
import pathlib
import shutil
import subprocess
import tempfile
import time
import urllib.request

from live_public_audit import ENGINE_EXE, OUT_DIR, PORTABLE_DIR, RawCdpWs, free_port, req_json


def visit_and_wait(cdp_http: str, url: str, ready_js: str, extract_js: str, max_wait: float = 28.0, shot_name: str | None = None):
    targets = json.loads(urllib.request.urlopen(f"{cdp_http}/json/list", timeout=10).read())
    page_target = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
    ws = RawCdpWs(page_target["webSocketDebuggerUrl"], timeout=40.0)
    try:
        ws.call("Page.navigate", {"url": url})
        t0 = time.time()
        time.sleep(3.0)
        gated = False
        while time.time() - t0 < max_wait:
            chk = ws.call("Runtime.evaluate", {
                "expression": f"""(() => {{
                    const t = (document.title || '').toLowerCase();
                    const b = (document.body ? document.body.innerText : '').toLowerCase();
                    const hasTurnstile = !!document.querySelector('iframe[src*="challenges.cloudflare.com"], .cf-turnstile, #challenge-running');
                    const isGated = hasTurnstile || t.includes('just a moment') || b.includes('verify you are human');
                    if (isGated) return {{ gated: true, ready: false, title: document.title }};
                    return {{ gated: false, ready: Boolean({ready_js}), title: document.title }};
                }})()""",
                "returnByValue": True,
            }).get("result", {}).get("value") or {}
            if chk.get("gated"):
                gated = True
                break
            if chk.get("ready"):
                time.sleep(1.0)
                break
            time.sleep(0.8)

        if gated:
            return {"status": "CAPTCHA_GATED_SKIPPED"}

        val = ws.call("Runtime.evaluate", {
            "expression": extract_js,
            "awaitPromise": True,
            "returnByValue": True,
        }, timeout=30.0).get("result", {}).get("value")

        if shot_name:
            try:
                shot = ws.call("Page.captureScreenshot", {"format": "png", "captureBeyondViewport": False}, timeout=15.0)
                if shot.get("data"):
                    (OUT_DIR / shot_name).write_bytes(base64.b64decode(shot["data"]))
            except Exception:
                pass
        return {"status": "OK", "elapsed": round(time.time() - t0, 1), "data": val}
    finally:
        ws.close()


CREEPJS_FULL_JS = r"""(async () => {
    // Expand hidden modal/tooltip details if available by inspecting DOM + full text
    const fullText = document.body ? document.body.innerText : '';
    const sections = {};
    const blocks = Array.from(document.querySelectorAll('#fingerprint-data > div, .flex-grid > div, .col-six, .col-four'));
    for (const el of blocks) {
        const strong = el.querySelector('strong, .block-text');
        const txt = (el.innerText || '').trim();
        if (txt && txt.length < 1800) {
            const key = (strong ? strong.innerText.trim() : txt.split('\n')[0]).slice(0, 40);
            if (key && !sections[key]) sections[key] = txt;
        }
    }
    // Extract exact `like headless`, `headless`, `stealth` sub-reasons from title/modal data
    const tooltips = Array.from(document.querySelectorAll('.modal-container, .help, [data-content], .lies, .trash, .blocked, .alert'))
        .map(e => ({ cls: e.className, txt: (e.innerText || '').trim().slice(0, 260), attr: e.getAttribute('data-content') || '' }))
        .filter(x => x.txt || x.attr);
    // Click `like headless` link to see exact breakdown!
    const lhLink = Array.from(document.querySelectorAll('a, span, div')).find(e => e.innerText && e.innerText.includes('like headless:'));
    let likeHeadlessDetail = '';
    if (lhLink) {
        const a = lhLink.querySelector('a') || lhLink;
        try { a.click(); await new Promise(r => setTimeout(r, 200)); } catch {}
        const modal = document.querySelector('#creep-modal, .modal, [role="dialog"]');
        if (modal) likeHeadlessDetail = modal.innerText.trim();
    }
    return { fullText, likeHeadlessDetail, tooltips: tooltips.slice(0, 40) };
})()"""

IPHEY_FULL_JS = r"""(() => {
    const txt = document.body ? document.body.innerText : '';
    const cards = Array.from(document.querySelectorAll('[class*="card"], [class*="status"], [class*="item"], section'))
        .map(e => e.innerText.trim())
        .filter(t => t && t.length < 500)
        .slice(0, 30);
    return { fullText: txt.slice(0, 4000), cards };
})()"""

PIXELSCAN_FULL_JS = r"""(() => {
    const txt = document.body ? document.body.innerText : '';
    return { fullText: txt.slice(0, 5000) };
})()"""

DEVICEINFO_FULL_JS = r"""(() => {
    const pre = document.querySelector('pre, code, .raw, [class*="json"], [class*="result"], [class*="bot"]');
    const txt = document.body ? document.body.innerText : '';
    return { preText: pre ? pre.innerText : '', fullText: txt.slice(0, 4000) };
})()"""


def main():
    egress = json.loads(urllib.request.urlopen(
        "http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,timezone,query", timeout=10
    ).read().decode())
    print(f"Egress: {egress}")

    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_pub_deep_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(PORTABLE_DIR),
    )
    for _ in range(100):
        try:
            if urllib.request.urlopen(f"{base}/api/health", timeout=1).status == 200:
                break
        except Exception:
            time.sleep(0.1)

    out = {"egress": egress, "profiles": {}}
    try:
        for label, os_fam in [("windows", "windows"), ("macos", "macos")]:
            print(f"\n================ DEEP PUBLIC AUDIT: {label} ================")
            prof = req_json(base, "POST", "/api/profiles", {
                "name": f"DeepPub-{label}",
                "osFamily": os_fam,
                "spoofing": {
                    "canvas": "intelligent",
                    "webgl": "noise",
                    "audio": "noise",
                    "fonts": "automatic",
                    "timezone": {"mode": "manual", "value": egress["timezone"]},
                    "language": "en-US",
                    "languages": "en-US,en",
                    "webrtc": {"mode": "manual", "publicIp": egress["query"]},
                    "geolocation": {"mode": "manual", "latitude": egress["lat"], "longitude": egress["lon"], "accuracy": 80},
                },
                "browserSettings": {"headless": False},
            })
            pid = prof["id"]
            print(f"GPU: {prof['fingerprint']['webglMeta']['renderer']}")
            rt = req_json(base, "POST", f"/api/profiles/{pid}/start", {})
            cdp_http = rt["cdpHttpUrl"]
            pres = {"gpu": prof["fingerprint"]["webglMeta"], "sites": {}}
            try:
                # 1. CreepJS
                r_cr = visit_and_wait(
                    cdp_http, "https://abrahamjuliot.github.io/creepjs/",
                    "document.body && document.body.innerText.includes('FP ID:') && document.body.innerText.includes('Headless') && document.body.innerText.includes('Lies')",
                    CREEPJS_FULL_JS, max_wait=25.0, shot_name=f"deep_{label}_creepjs.png",
                )
                pres["sites"]["creepjs"] = r_cr
                if r_cr.get("status") == "OK":
                    ft = r_cr["data"]["fullText"]
                    for kw in ("Headless", "Lies", "Trash", "Worker", "WebGL", "Canvas 2d", "Audio", "Fonts", "Screen", "Navigator", "Timezone"):
                        idx = ft.find(kw)
                        if idx != -1:
                            print(f"  [CreepJS/{kw}] {ft[idx:idx+240].replace(chr(10), ' | ')}")
                    if r_cr["data"].get("likeHeadlessDetail"):
                        print(f"  [CreepJS/LikeHeadlessModal] {r_cr['data']['likeHeadlessDetail'][:400]}")

                # 2. DeviceAndBrowserInfo
                r_di = visit_and_wait(
                    cdp_http, "https://deviceandbrowserinfo.com/are_you_a_bot",
                    "document.body && (document.body.innerText.includes('\"isBot\"') || document.body.innerText.includes('are likely a') || document.body.innerText.includes('human') || document.body.innerText.includes('hasWebdriverTrue\":'))",
                    DEVICEINFO_FULL_JS, max_wait=22.0, shot_name=f"deep_{label}_deviceinfo.png",
                )
                pres["sites"]["deviceinfo"] = r_di
                if r_di.get("status") == "OK":
                    print(f"  [DeviceInfo ({r_di['elapsed']}s)] pre={r_di['data']['preText'][:500]!r}")
                    print(f"  [DeviceInfo text] {r_di['data']['fullText'][:500].replace(chr(10), ' | ')}")

                # 3. IPhey
                r_ip = visit_and_wait(
                    cdp_http, "https://iphey.com/",
                    "document.body && !document.body.innerText.includes('Temporary value') && document.body.innerText.includes('MX SCORE')",
                    IPHEY_FULL_JS, max_wait=25.0, shot_name=f"deep_{label}_iphey.png",
                )
                pres["sites"]["iphey"] = r_ip
                if r_ip.get("status") == "OK":
                    print(f"  [IPhey ({r_ip['elapsed']}s)] {r_ip['data']['fullText'][:600].replace(chr(10), ' | ')}")

                # 4. Pixelscan
                r_px = visit_and_wait(
                    cdp_http, "https://pixelscan.net/fingerprint-check",
                    "document.body && !document.body.innerText.includes('Collecting Data') && !document.body.innerText.includes('is scanning')",
                    PIXELSCAN_FULL_JS, max_wait=28.0, shot_name=f"deep_{label}_pixelscan.png",
                )
                pres["sites"]["pixelscan"] = r_px
                if r_px.get("status") == "OK":
                    print(f"  [Pixelscan ({r_px['elapsed']}s)] {r_px['data']['fullText'][:650].replace(chr(10), ' | ')}")
            finally:
                req_json(base, "POST", f"/api/profiles/{pid}/stop", {})
            out["profiles"][label] = pres

        dest = OUT_DIR / "deep_public_report.json"
        dest.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved deep report -> {dest}")
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    main()
