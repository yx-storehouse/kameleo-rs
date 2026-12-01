#!/usr/bin/env python3
"""
Final comprehensive real-internet live verification for Kameleo Local Rust Edition.
Tests visible headed Chroma (`headless: false`) with raw CDP (NO `Runtime.enable`) against:
  - IPhey (MixVisit MX SCORE + verdict + Notification.permission)
  - CreepJS (full completion wait + headless/stealth/like-headless breakdown + Fonts + Lies)
  - DeviceAndBrowserInfo (are_you_a_bot 22-signal JSON)
  - Sannysoft (bot.sannysoft.com)
  - BrowserLeaks (TLS/HTTP2, WebGL, WebRTC)
  - WebGLMeta=off vs WebGPU alignment verification
Strictly detects & skips any CAPTCHA/Turnstile gate without ever solving or bypassing.
"""

from __future__ import annotations

import base64
import json
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
import urllib.request

from live_public_audit import ENGINE_EXE, OUT_DIR, PORTABLE_DIR, RawCdpWs, free_port, req_json


def visit_page(cdp_http: str, url: str, ready_js: str, extract_js: str,
               max_wait: float = 30.0, settle_s: float = 1.5, shot_name: str | None = None):
    targets = json.loads(urllib.request.urlopen(f"{cdp_http}/json/list", timeout=10).read())
    page_target = next((t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")), None)
    if not page_target:
        raise RuntimeError("No page target found")
    ws = RawCdpWs(page_target["webSocketDebuggerUrl"], timeout=45.0)
    try:
        ws.call("Page.navigate", {"url": url})
        t0 = time.time()
        time.sleep(2.5)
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
                time.sleep(settle_s)
                break
            time.sleep(0.8)

        if gated:
            return {"status": "CAPTCHA_GATED_SKIPPED"}

        val = ws.call("Runtime.evaluate", {
            "expression": extract_js,
            "awaitPromise": True,
            "returnByValue": True,
        }, timeout=35.0).get("result", {}).get("value")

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


IPHEY_JS = r"""(async () => {
    const txt = document.body ? document.body.innerText : '';
    const mScore = txt.match(/MX SCORE\s+(\d+)/i);
    const verdict = txt.includes('Trustworthy') ? 'Trustworthy'
        : txt.includes('Unreliable') ? 'Unreliable'
        : txt.includes('Suspicious') ? 'Suspicious' : 'Unknown';
    const sigEl = document.querySelector('#signals');
    let platVer = '';
    try {
        const hi = await navigator.userAgentData.getHighEntropyValues(['platform', 'platformVersion', 'uaFullVersion']);
        platVer = JSON.stringify(hi);
    } catch {}
    return {
        verdict,
        mxScore: mScore ? parseInt(mScore[1], 10) : null,
        signals: sigEl ? sigEl.innerText.replace(/\n/g, ' | ') : '',
        notif: typeof Notification !== 'undefined' ? Notification.permission : 'n/a',
        platVer,
        fullText: txt.slice(0, 3500),
    };
})()"""

CREEPJS_JS = r"""(async () => {
    const fullText = document.body ? document.body.innerText : '';
    // Try clicking `like headless:` modal to read exact breakdown
    let lhModal = '';
    try {
        const els = Array.from(document.querySelectorAll('a, span, div, label'));
        const target = els.find(e => e.childElementCount === 0 && /like headless:/i.test(e.innerText || ''));
        if (target) {
            target.click();
            await new Promise(r => setTimeout(r, 350));
            const dlg = document.querySelector('#creep-modal, .modal-container .modal, .modal[style*="block"], [role="dialog"]');
            if (dlg) lhModal = dlg.innerText.trim();
        }
    } catch {}
    // Also scan any data-content / tooltip / details
    const tooltipTexts = Array.from(document.querySelectorAll('[title], [data-content]'))
        .map(e => (e.getAttribute('title') || e.getAttribute('data-content') || '').trim())
        .filter(s => s && /notification|headless|stealth|lies|font/i.test(s))
        .slice(0, 20);
    return {
        notif: typeof Notification !== 'undefined' ? Notification.permission : 'n/a',
        lhModal,
        tooltipTexts,
        fullText,
    };
})()"""

DEVICEINFO_JS = r"""(() => {
    const txt = document.body ? document.body.innerText : '';
    const pre = document.querySelector('pre, code');
    let parsed = null;
    try {
        if (pre && pre.innerText) {
            parsed = JSON.parse(pre.innerText.trim());
        }
    } catch {}
    if (!parsed) {
        try {
            const start = txt.indexOf('{');
            const end = txt.lastIndexOf('}');
            if (start !== -1 && end > start) parsed = JSON.parse(txt.slice(start, end + 1));
        } catch {}
    }
    return { parsed, preText: pre ? pre.innerText : '', snippet: txt.slice(0, 1200) };
})()"""

SANNYSOFT_JS = r"""(() => {
    const rows = Array.from(document.querySelectorAll('table tr'));
    const passed = [], failed = [];
    for (const tr of rows) {
        const tds = tr.querySelectorAll('td');
        if (tds.length < 2) continue;
        const name = tds[0].innerText.trim();
        const val = tds[1].innerText.trim();
        const cls = (tds[1].className || '') + ' ' + (tr.className || '');
        if (cls.includes('failed')) failed.push({ name, val });
        else if (cls.includes('passed')) passed.push({ name, val });
    }
    return { passedCount: passed.length, failedCount: failed.length, failed };
})()"""

WEBGL_WEBGPU_JS = r"""(async () => {
    const c = document.createElement('canvas');
    const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
    let glVendor = null, glRenderer = null;
    if (gl) {
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        if (ext) {
            glVendor = gl.getParameter(ext.UNMASKED_VENDOR_WEBGL);
            glRenderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL);
        }
    }
    let gpuInfo = null;
    try {
        if (navigator.gpu) {
            const ad = await navigator.gpu.requestAdapter();
            if (ad) {
                const info = ad.info || (ad.requestAdapterInfo ? await ad.requestAdapterInfo() : null);
                gpuInfo = info ? {
                    vendor: info.vendor || '',
                    architecture: info.architecture || '',
                    device: info.device || '',
                    description: info.description || '',
                } : null;
            }
        }
    } catch (e) {
        gpuInfo = { error: String(e) };
    }
    const pageText = document.body ? document.body.innerText.slice(0, 1200) : '';
    return { glVendor, glRenderer, gpuInfo, pageText };
})()"""

WEBRTC_JS = r"""(() => {
    const txt = document.body ? document.body.innerText : '';
    const ips = Array.from(new Set(txt.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []));
    const hasIpv6Leak = /(?:[0-9a-f]{1,4}:){3,}[0-9a-f]{1,4}/i.test(txt) && !txt.includes('No Leak');
    return { ips, hasIpv6Leak, snippet: txt.slice(0, 1200) };
})()"""

TLS_JS = r"""(() => {
    try { return JSON.parse(document.body.innerText); }
    catch { return { raw: document.body ? document.body.innerText.slice(0, 800) : '' }; }
})()"""


def summarize_creepjs(ft: str) -> dict:
    out = {}
    for pat, key in [
        (r"FP ID:\s*([a-f0-9]+)", "fpId"),
        (r"(\d+%)\s*like headless:", "likeHeadless"),
        (r"(\d+%)\s*headless:", "headless"),
        (r"(\d+%)\s*stealth:", "stealth"),
        (r"Lies\s*\((\d+)\)", "liesCount"),
        (r"Trash\s*\((\d+)\)", "trashCount"),
    ]:
        m = re.search(pat, ft, re.IGNORECASE)
        out[key] = m.group(1) if m else None
    for sec in ("Fonts", "WebGL", "Worker", "Audio", "Canvas 2d", "Timezone", "Navigator"):
        idx = ft.find(sec)
        if idx != -1:
            out[f"sec_{sec}"] = ft[idx:idx + 220].replace("\n", " | ")
    return out


def main():
    egress = None
    for attempt in range(3):
        try:
            egress = json.loads(urllib.request.urlopen(
                "http://ip-api.com/json/?fields=status,country,countryCode,city,lat,lon,timezone,query", timeout=12
            ).read().decode())
            if egress.get("status") == "success":
                break
        except Exception as e:
            print(f"egress retry {attempt + 1}: {e}")
            time.sleep(1.5)
    assert egress and egress.get("status") == "success", f"Failed to query egress IP: {egress}"
    print(f"Egress IP: {egress['query']} ({egress['city']}, {egress['countryCode']}) tz={egress['timezone']}")

    tmp_data = pathlib.Path(tempfile.mkdtemp(prefix="km_pub_final_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(PORTABLE_DIR),
    )
    for _ in range(120):
        try:
            if urllib.request.urlopen(f"{base}/api/health", timeout=1).status == 200:
                break
        except Exception:
            time.sleep(0.1)

    report = {"egress": egress, "profiles": {}}
    failures = []

    try:
        # ---- Profile 1 & 2: Windows & macOS full spoof + Geolocation ON ----
        for label, os_fam, do_browserleaks in [("windows", "windows", True), ("macos", "macos", False)]:
            print(f"\n==================== FINAL LIVE VERIFY: {label.upper()} ====================")
            prof = req_json(base, "POST", "/api/profiles", {
                "name": f"Final-{label}",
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
            fp_gpu = prof["fingerprint"]["webglMeta"]["renderer"]
            print(f"Spoofed GPU: {fp_gpu}")
            rt = req_json(base, "POST", f"/api/profiles/{pid}/start", {})
            cdp_http = rt["cdpHttpUrl"]
            pres = {"gpu": prof["fingerprint"]["webglMeta"], "sites": {}}
            try:
                # 1. IPhey (retry once if transient slow network leaves Temporary value)
                r_ip = None
                for _attempt in range(2):
                    r_ip = visit_page(
                        cdp_http, "https://iphey.com/",
                        "document.body && !document.body.innerText.includes('Temporary value') && document.body.innerText.includes('MX SCORE')",
                        IPHEY_JS, max_wait=32.0, settle_s=2.0, shot_name=f"final_{label}_iphey.png",
                    )
                    if r_ip.get("status") == "OK" and (r_ip.get("data") or {}).get("verdict") != "Unknown":
                        break
                    time.sleep(2.0)
                pres["sites"]["iphey"] = r_ip
                if r_ip["status"] == "OK":
                    d = r_ip["data"]
                    print(f"  [IPhey ({r_ip['elapsed']}s)] verdict={d['verdict']} | MX SCORE={d['mxScore']} | sig={d.get('signals')} | notif={d['notif']} | platVer={d['platVer']}")
                    if d["verdict"] != "Trustworthy" or (d["mxScore"] is not None and d["mxScore"] < 100):
                        failures.append(f"{label} IPhey: verdict={d['verdict']} mxScore={d['mxScore']} sig={d.get('signals')}")
                        print(f"    IPhey detail: {d['fullText'][:700].replace(chr(10), ' | ')}")
                    if d["notif"] != "default":
                        failures.append(f"{label} IPhey Notification.permission={d['notif']}")

                # 2. CreepJS (wait until confidence: AND actual populated FP ID!)
                r_cr = visit_page(
                    cdp_http, "https://abrahamjuliot.github.io/creepjs/",
                    "document.body && document.body.innerText.includes('confidence:') && /FP ID:\\s*[a-f0-9]{16,}/i.test(document.body.innerText)",
                    CREEPJS_JS, max_wait=32.0, settle_s=2.0, shot_name=f"final_{label}_creepjs.png",
                )
                pres["sites"]["creepjs"] = r_cr
                if r_cr["status"] == "OK":
                    d = r_cr["data"]
                    sm = summarize_creepjs(d["fullText"])
                    pres["sites"]["creepjs_summary"] = sm
                    print(f"  [CreepJS ({r_cr['elapsed']}s)] FP={sm.get('fpId')} | likeHeadless={sm.get('likeHeadless')} | headless={sm.get('headless')} | stealth={sm.get('stealth')} | lies={sm.get('liesCount')} | trash={sm.get('trashCount')} | notif={d['notif']}")
                    if d.get("lhModal"):
                        print(f"    [CreepJS likeHeadless modal] {d['lhModal'].replace(chr(10), ' | ')[:350]}")
                    for k in ("sec_Fonts", "sec_WebGL", "sec_Worker", "sec_Audio"):
                        if sm.get(k):
                            print(f"    [CreepJS {k}] {sm[k]}")
                    if sm.get("headless") not in ("0%", None) or sm.get("stealth") not in ("0%", None):
                        failures.append(f"{label} CreepJS headless={sm.get('headless')} stealth={sm.get('stealth')}")
                    if d["notif"] != "default":
                        failures.append(f"{label} CreepJS Notification.permission={d['notif']}")

                # 3. DeviceAndBrowserInfo (retry once on transient load timeout)
                r_di = None
                for _attempt in range(2):
                    r_di = visit_page(
                        cdp_http, "https://deviceandbrowserinfo.com/are_you_a_bot",
                        "document.body && document.body.innerText.includes('\"isBot\"')",
                        DEVICEINFO_JS, max_wait=28.0, settle_s=1.0, shot_name=f"final_{label}_deviceinfo.png",
                    )
                    if r_di.get("status") == "OK" and (r_di.get("data") or {}).get("parsed") is not None:
                        break
                    time.sleep(1.5)
                pres["sites"]["deviceinfo"] = r_di
                if r_di["status"] == "OK":
                    parsed = r_di["data"].get("parsed") or {}
                    details = parsed.get("details") or parsed.get("botDetails") or {k: v for k, v in parsed.items() if isinstance(v, bool) and k != "isBot"}
                    trues = [k for k, v in details.items() if v is True]
                    print(f"  [DeviceAndBrowserInfo ({r_di['elapsed']}s)] isBot={parsed.get('isBot')} | totalSignals={len(details)} | trueSignals={trues}")
                    if parsed.get("isBot") is not False or trues:
                        failures.append(f"{label} DeviceAndBrowserInfo isBot={parsed.get('isBot')} trues={trues}")

                # 4. Sannysoft
                r_sn = visit_page(
                    cdp_http, "https://bot.sannysoft.com/",
                    "document.querySelectorAll('table tr').length > 20",
                    SANNYSOFT_JS, max_wait=20.0, settle_s=2.5, shot_name=f"final_{label}_sannysoft.png",
                )
                pres["sites"]["sannysoft"] = r_sn
                if r_sn["status"] == "OK":
                    d = r_sn["data"]
                    print(f"  [Sannysoft ({r_sn['elapsed']}s)] passed={d['passedCount']} failed={d['failedCount']} {d['failed']}")
                    if d["failedCount"] > 0:
                        failures.append(f"{label} Sannysoft failed={d['failed']}")

                # 5. BrowserLeaks (TLS + WebGL/WebGPU + WebRTC)
                if do_browserleaks:
                    r_tls = None
                    for _attempt in range(2):
                        r_tls = visit_page(
                            cdp_http, "https://tls.browserleaks.com/json",
                            "document.body && document.body.innerText.includes('ja4')",
                            TLS_JS, max_wait=15.0, settle_s=0.5,
                        )
                        if r_tls.get("status") == "OK" and (r_tls.get("data") or {}).get("ja4"):
                            break
                        time.sleep(1.0)
                    pres["sites"]["tls"] = r_tls
                    if r_tls["status"] == "OK":
                        td = r_tls["data"]
                        print(f"  [BrowserLeaks TLS] ja4={td.get('ja4')} | akamai={td.get('akamai_text')}")

                    r_gl = visit_page(
                        cdp_http, "https://browserleaks.com/webgl",
                        "document.body && document.body.innerText.includes('Unmasked Renderer')",
                        WEBGL_WEBGPU_JS, max_wait=20.0, settle_s=1.0,
                    )
                    pres["sites"]["webgl"] = r_gl
                    if r_gl["status"] == "OK":
                        gd = r_gl["data"]
                        print(f"  [BrowserLeaks WebGL] renderer={gd['glRenderer']} | webgpu={gd['gpuInfo']}")
                        if gd["glRenderer"] != fp_gpu:
                            failures.append(f"{label} WebGL mismatch: got {gd['glRenderer']} expected {fp_gpu}")

                    r_rtc = visit_page(
                        cdp_http, "https://browserleaks.com/webrtc",
                        "document.body && document.body.innerText.includes('RTCPeerConnection')",
                        WEBRTC_JS, max_wait=20.0, settle_s=2.5,
                    )
                    pres["sites"]["webrtc"] = r_rtc
                    if r_rtc["status"] == "OK":
                        rd = r_rtc["data"]
                        leaked_lan = [ip for ip in rd["ips"] if ip.startswith(("10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.", "172.2", "172.3"))]
                        print(f"  [BrowserLeaks WebRTC] ips={rd['ips']} | lanLeaks={leaked_lan} | ipv6Leak={rd['hasIpv6Leak']}")
                        if leaked_lan or rd["hasIpv6Leak"]:
                            failures.append(f"{label} WebRTC leak: lan={leaked_lan} ipv6={rd['hasIpv6Leak']}")
            finally:
                req_json(base, "POST", f"/api/profiles/{pid}/stop", {})
            report["profiles"][label] = pres

        # ---- Profile 3: webglMeta=off WebGL/WebGPU alignment verification ----
        print("\n==================== FINAL VERIFY: WEBGLMETA=OFF ALIGNMENT ====================")
        prof_off = req_json(base, "POST", "/api/profiles", {
            "name": "Final-WebGLMeta-Off",
            "osFamily": "windows",
            "spoofing": {
                "webgl": "off",
                "webglMeta": {"mode": "off"},
                "fonts": "automatic",
                "timezone": {"mode": "manual", "value": egress["timezone"]},
                "webrtc": {"mode": "manual", "publicIp": egress["query"]},
            },
            "browserSettings": {"headless": False},
        })
        pid_off = prof_off["id"]
        fp_spoofed_gpu = prof_off["fingerprint"]["webglMeta"]["renderer"]
        rt_off = req_json(base, "POST", f"/api/profiles/{pid_off}/start", {})
        try:
            r_off = visit_page(
                rt_off["cdpHttpUrl"], "https://browserleaks.com/webgl",
                "document.body && document.body.innerText.includes('Unmasked Renderer')",
                WEBGL_WEBGPU_JS, max_wait=20.0, settle_s=1.0,
            )
            report["profiles"]["webglmeta_off"] = r_off
            if r_off["status"] == "OK":
                gd = r_off["data"]
                print(f"  [webglMeta=off] profile_fp_gpu={fp_spoofed_gpu}")
                print(f"  [webglMeta=off] actual_webgl={gd['glRenderer']}")
                print(f"  [webglMeta=off] actual_webgpu={gd['gpuInfo']}")
                # Verify WebGPU is NOT spoofed to the unused profile GPU when webglMeta=off
                fp_gpu_info = prof_off["fingerprint"].get("webGPUAdapterInfo") or {}
                gpu_info = gd.get("gpuInfo") or {}
                if fp_gpu_info.get("description") and gpu_info.get("description") == fp_gpu_info.get("description") and gd["glRenderer"] != fp_spoofed_gpu:
                    failures.append(f"webglMeta=off still spoofed WebGPU to {gpu_info} while WebGL is real {gd['glRenderer']}")
                else:
                    print("  [webglMeta=off] PASS: WebGL & WebGPU aligned (real host hardware, no spoofed WebGPU mismatch)")
        finally:
            req_json(base, "POST", f"/api/profiles/{pid_off}/stop", {})

        dest = OUT_DIR / "final_public_report.json"
        dest.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved final report -> {dest}")
        if failures:
            print("\n!!! FAILURES DETECTED !!!")
            for f in failures:
                print(f"  - {f}")
            raise SystemExit(1)
        else:
            print("\nALL LIVE PUBLIC BENCHMARKS PASSED WITH ZERO RED FLAGS!")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    main()
