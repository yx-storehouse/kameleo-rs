#!/usr/bin/env python3
"""
Live public fingerprint site verification across ALL 4 browser products in Kameleo-RS v2.1.0:
  1. Chrome 158 (Windows, Chroma 158, default webgl='off')
  2. Edge 158 (Windows, Chroma 158, default webgl='off')
  3. Safari 27 (macOS, Chroma 158, default webgl='off', 7 Chrome APIs hidden)
  4. Firefox 158 (Windows, Junglefox 158, Pure-Rust Juggler driver)

Sites tested (visible window `headless: false`, raw CDP / Juggler without Playwright stealth flags):
  - IPhey (https://iphey.com/)
  - DeviceAndBrowserInfo (https://deviceandbrowserinfo.com/are_you_a_bot)
  - Sannysoft (https://bot.sannysoft.com/)
  - CreepJS (https://abrahamjuliot.github.io/creepjs/)
  - BrowserLeaks WebGL (https://browserleaks.com/webgl)
  - BrowserLeaks WebRTC (https://browserleaks.com/webrtc)

Strictly detects and skips any CAPTCHA/Turnstile gate without solving or bypassing.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from live_public_audit import ENGINE_EXE, RawCdpWs, free_port, req_json
from live_final_verify import (
    CREEPJS_JS,
    DEVICEINFO_JS,
    IPHEY_JS,
    SANNYSOFT_JS,
    WEBGL_WEBGPU_JS,
    WEBRTC_JS,
    summarize_creepjs,
    visit_page,
)
from test_v550_upgrade import SimpleWs, fetch_ui_token

ROOT = Path(__file__).resolve().parent.parent


class JugglerDriver:
    """Minimal Juggler WS page navigator & JS evaluator for Junglefox 158."""

    def __init__(self, ws_url: str, headers=None):
        self.ws = SimpleWs(ws_url, headers=headers, timeout=20.0)
        self.seq = 1
        self.session_id = None
        self.frame_id = None
        self.ctx_id = None
        self._bootstrap()

    def _next_id(self) -> int:
        i = self.seq
        self.seq += 1
        return i

    def _drain_until(self, call_id: int | None, cond=None, timeout: float = 15.0):
        deadline = time.time() + timeout
        resp = None
        while time.time() < deadline:
            remaining = max(0.2, deadline - time.time())
            self.ws.sock.settimeout(remaining)
            try:
                msg = json.loads(self.ws.recv_text())
            except Exception:
                if call_id is None and cond and cond():
                    return resp
                raise
            method = msg.get("method")
            params = msg.get("params") or {}
            if method == "Browser.attachedToTarget":
                ti = params.get("targetInfo") or {}
                if ti.get("type") == "page" and not self.session_id:
                    self.session_id = params.get("sessionId")
            elif method == "Page.frameAttached":
                if not params.get("parentFrameId"):
                    self.frame_id = params.get("frameId")
            elif method == "Runtime.executionContextCreated":
                aux = params.get("auxData") or {}
                if aux.get("frameId") == self.frame_id and aux.get("name", "") == "":
                    self.ctx_id = params.get("executionContextId")
            if call_id is not None and msg.get("id") == call_id:
                resp = msg
                if cond is None or cond():
                    return resp
            if call_id is None and cond and cond():
                return resp
        return resp

    def _send(self, method: str, params=None, session_id=None) -> int:
        cid = self._next_id()
        obj = {"id": cid, "method": method}
        if params is not None:
            obj["params"] = params
        if session_id:
            obj["sessionId"] = session_id
        self.ws.send_text(json.dumps(obj))
        return cid

    def _bootstrap(self):
        cid = self._send("Browser.enable", {"attachToDefaultContext": True})
        self._drain_until(cid, cond=lambda: self.session_id is not None and self.frame_id is not None, timeout=10.0)
        if not self.session_id:
            cid2 = self._send("Browser.newPage", {})
            self._drain_until(cid2, cond=lambda: self.session_id is not None and self.frame_id is not None, timeout=10.0)
        if self.session_id and not self.frame_id:
            try:
                self._drain_until(None, cond=lambda: self.frame_id is not None, timeout=8.0)
            except Exception:
                pass

    def eval_js(self, expr: str, timeout: float = 20.0):
        if not self.ctx_id:
            return None
        # Wrap async expressions with a short poll if needed; for sync or promise:
        # Juggler Runtime.evaluate does NOT await promises natively — handle sync directly,
        # and for async extractors store result on window.__kmRes and poll!
        cid = self._send(
            "Runtime.evaluate",
            {"executionContextId": self.ctx_id, "expression": expr, "returnByValue": True},
            session_id=self.session_id,
        )
        res = self._drain_until(cid, timeout=timeout) or {}
        robj = (res.get("result") or {}).get("result") or {}
        if "value" in robj:
            return robj["value"]
        return None

    def eval_maybe_async(self, expr: str, timeout: float = 20.0):
        # Launch expression and resolve whether sync or Promise into window.__kmAsyncRes
        kick = f"""(() => {{
            window.__kmAsyncDone = false;
            window.__kmAsyncVal = null;
            try {{
                const r = ({expr});
                if (r && typeof r.then === 'function') {{
                    r.then(v => {{ window.__kmAsyncVal = v; window.__kmAsyncDone = true; }})
                     .catch(e => {{ window.__kmAsyncVal = {{ __err: String(e) }}; window.__kmAsyncDone = true; }});
                }} else {{
                    window.__kmAsyncVal = r;
                    window.__kmAsyncDone = true;
                }}
            }} catch (e) {{
                window.__kmAsyncVal = {{ __err: String(e) }};
                window.__kmAsyncDone = true;
            }}
            return true;
        }})()"""
        self.eval_js(kick, timeout=10.0)
        deadline = time.time() + timeout
        while time.time() < deadline:
            st = self.eval_js("window.__kmAsyncDone ? {done:true, val:window.__kmAsyncVal} : {done:false}", timeout=8.0)
            if isinstance(st, dict) and st.get("done"):
                return st.get("val")
            time.sleep(0.25)
        return None

    def visit_page(self, url: str, ready_js: str, extract_js: str, max_wait: float = 30.0, settle_s: float = 1.5):
        self.ctx_id = None
        cid = self._send("Page.navigate", {"frameId": self.frame_id, "url": url}, session_id=self.session_id)
        t0 = time.time()
        try:
            self._drain_until(cid, cond=lambda: self.ctx_id is not None, timeout=15.0)
        except Exception:
            pass
        if not self.ctx_id:
            try:
                self._drain_until(None, cond=lambda: self.ctx_id is not None, timeout=10.0)
            except Exception:
                pass
        time.sleep(2.5)
        gated = False
        while time.time() - t0 < max_wait:
            chk = self.eval_js(f"""(() => {{
                const t = (document.title || '').toLowerCase();
                const b = (document.body ? document.body.innerText : '').toLowerCase();
                const hasTurnstile = !!document.querySelector('iframe[src*="challenges.cloudflare.com"], .cf-turnstile, #challenge-running');
                const isGated = hasTurnstile || t.includes('just a moment') || b.includes('verify you are human');
                if (isGated) return {{ gated: true, ready: false }};
                return {{ gated: false, ready: Boolean({ready_js}) }};
            }})()""", timeout=10.0)
            if isinstance(chk, dict):
                if chk.get("gated"):
                    gated = True
                    break
                if chk.get("ready"):
                    time.sleep(settle_s)
                    break
            time.sleep(0.8)
        if gated:
            return {"status": "CAPTCHA_GATED_SKIPPED"}
        val = self.eval_maybe_async(extract_js, timeout=25.0)
        return {"status": "OK", "elapsed": round(time.time() - t0, 1), "data": val}

    def close(self):
        self.ws.close()


def main():
    tmp_data = Path(tempfile.mkdtemp(prefix="km_live_v550_"))
    port = free_port()
    base = f"http://127.0.0.1:{port}"
    proc = subprocess.Popen(
        [str(ENGINE_EXE), "--host", "127.0.0.1", "--port", str(port), "--data-dir", str(tmp_data), "--headless-server"],
        cwd=str(ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        for _ in range(120):
            try:
                with urllib.request.urlopen(f"{base}/api/health", timeout=1) as r:
                    if r.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        token = fetch_ui_token(base)
        os.environ["KAMELEO_API_TOKEN_CACHE"] = token

        def api(method: str, path: str, body=None):
            data = json.dumps(body).encode("utf-8") if body is not None else None
            hdrs = {"X-Kameleo-Token": token}
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=hdrs)
            with urllib.request.urlopen(req, timeout=45) as r:
                return json.loads(r.read().decode("utf-8", "replace"))

        # Check local host timezone so direct-connection IPhey timezone matches egress IP!
        egress_tz = "Asia/Shanghai"
        try:
            with urllib.request.urlopen("http://ip-api.com/json/?fields=status,query,timezone,countryCode", timeout=6) as r:
                eg = json.loads(r.read().decode())
                if eg.get("status") == "success":
                    egress_tz = eg["timezone"]
                    print(f"[Egress IP] {eg.get('query')} ({eg.get('countryCode')}) | TZ={egress_tz}")
        except Exception as e:
            print(f"[Egress IP] lookup failed ({e}), fallback TZ={egress_tz}")

        only_filter = [a.lower() for a in sys.argv[1:]]
        profiles_spec = [
            ("Chrome158_Win", "windows", "chrome"),
            ("Edge158_Win", "windows", "edge"),
            ("Safari27_Mac", "macos", "safari"),
            ("Firefox158_Win_JF", "windows", "firefox"),
        ]
        if only_filter:
            profiles_spec = [p for p in profiles_spec if p[2] in only_filter or p[0].lower() in only_filter]

        summary = {}
        for label, osf, bp in profiles_spec:
            print(f"\n============================================================")
            print(f" LIVE AUDIT: {label} (os={osf}, browser={bp})")
            print(f"============================================================")
            prof = api("POST", "/api/profiles", {
                "name": label,
                "osFamily": osf,
                "browserProduct": bp,
                "spoofing": {
                    "canvas": "intelligent",
                    "webgl": "off",
                    "audio": "noise",
                    "timezone": {"mode": "manual", "value": egress_tz},
                    "language": "en-US",
                    "languages": "en-US,en",
                },
                "browserSettings": {"headless": False, "startPage": "about:blank"},
            })
            pid = prof["id"]
            fp_gpu = prof["fingerprint"]["webglMeta"]
            print(f"  Profile UA : {prof['fingerprint']['userAgent']['reduced']}")
            print(f"  Profile GPU: {fp_gpu['vendor']} | {fp_gpu['renderer']}")

            rt = api("POST", f"/api/profiles/{pid}/start", {})
            proto = rt.get("automationProtocol", "cdp")
            pres = {"proto": proto, "gpu": fp_gpu, "sites": {}}
            jf_drv = None
            try:
                if proto == "juggler":
                    jf_drv = JugglerDriver(
                        f"ws://127.0.0.1:{port}/cdp/{pid}?token={token}",
                        headers={"X-Kameleo-Token": token},
                    )
                    visit = lambda url, rjs, ejs, mw=30.0, ss=1.5: jf_drv.visit_page(url, rjs, ejs, max_wait=mw, settle_s=ss)
                else:
                    cdp_http = rt["cdpHttpUrl"]
                    visit = lambda url, rjs, ejs, mw=30.0, ss=1.5: visit_page(cdp_http, url, rjs, ejs, max_wait=mw, settle_s=ss)

                # 1. IPhey
                try:
                    r_ip = visit(
                        "https://iphey.com/",
                        "(document.body.innerText.includes('Trustworthy') || document.body.innerText.includes('Unreliable') || document.body.innerText.includes('Suspicious'))",
                        IPHEY_JS, 28.0, 2.0,
                    )
                    pres["sites"]["iphey"] = r_ip
                    d = r_ip.get("data") or {}
                    print(f"  [IPhey] {r_ip['status']} | verdict={d.get('verdict')} | MX={d.get('mxScore')} | notif={d.get('notif')}")
                    if d.get("verdict") != "Trustworthy" and d.get("fullText"):
                        lines = [ln.strip() for ln in d["fullText"].splitlines() if ln.strip()][:18]
                        print("    IPhey lines:", " // ".join(lines))
                except Exception as e:
                    print(f"  [IPhey] ERR: {e}")

                # 2. DeviceAndBrowserInfo (are_you_a_bot)
                try:
                    r_db = visit(
                        "https://deviceandbrowserinfo.com/are_you_a_bot",
                        "(document.body.innerText.includes('isBot') || document.body.innerText.includes('You are human') || document.body.innerText.includes('You are a bot') || document.body.innerText.includes('isAutomated'))",
                        DEVICEINFO_JS, 22.0, 2.0,
                    )
                    pres["sites"]["deviceinfo"] = r_db
                    dd = ((r_db.get("data") or {}).get("parsed")) or {}
                    if dd:
                        is_bot = dd.get("isBot")
                        det = dd.get("botDetails") or {}
                        true_flags = [k for k, v in det.items() if v is True]
                        print(f"  [DeviceInfo] isBot={is_bot} | true_flags={true_flags}")
                    else:
                        snip = (r_db.get("data") or {}).get("snippet", "")
                        verdict_line = next((ln.strip() for ln in snip.splitlines() if "human" in ln.lower() or "bot" in ln.lower() and "playground" not in ln.lower()), snip[:180])
                        print(f"  [DeviceInfo] {r_db['status']} | verdict_line={verdict_line!r}")
                except Exception as e:
                    print(f"  [DeviceInfo] ERR: {e}")

                # 3. Sannysoft
                try:
                    r_ss = visit(
                        "https://bot.sannysoft.com/",
                        "(document.querySelectorAll('table tr').length > 15)",
                        SANNYSOFT_JS, 20.0, 1.5,
                    )
                    pres["sites"]["sannysoft"] = r_ss
                    sd = r_ss.get("data") or {}
                    print(f"  [Sannysoft] passed={sd.get('passedCount')} failed={sd.get('failedCount')} | failed_items={sd.get('failed')}")
                except Exception as e:
                    print(f"  [Sannysoft] ERR: {e}")

                # 4. CreepJS
                try:
                    r_cj = visit(
                        "https://abrahamjuliot.github.io/creepjs/",
                        "(document.body.innerText.includes('FP ID:') && /\\d+%\\s*headless:/i.test(document.body.innerText))",
                        CREEPJS_JS, 38.0, 2.0,
                    )
                    pres["sites"]["creepjs"] = r_cj
                    ft = (r_cj.get("data") or {}).get("fullText", "")
                    cs = summarize_creepjs(ft)
                    print(f"  [CreepJS] FP={cs.get('fpId')} | headless={cs.get('headless')} | likeHeadless={cs.get('likeHeadless')} | stealth={cs.get('stealth')} | lies={cs.get('liesCount')} | trash={cs.get('trashCount')}")
                    for k in ("sec_WebGL", "sec_Worker", "sec_Fonts", "sec_Navigator"):
                        if cs.get(k):
                            print(f"    {k}: {cs[k][:160]}")
                except Exception as e:
                    print(f"  [CreepJS] ERR: {e}")

                # 5. BrowserLeaks WebGL
                try:
                    r_gl = visit(
                        "https://browserleaks.com/webgl",
                        "(document.body.innerText.toLowerCase().includes('unmasked renderer') || document.body.innerText.toLowerCase().includes('webgl'))",
                        WEBGL_WEBGPU_JS, 20.0, 1.0,
                    )
                    pres["sites"]["webgl"] = r_gl
                    gd = r_gl.get("data") or {}
                    print(f"  [BrowserLeaks WebGL] vendor={gd.get('glVendor')!r} | renderer={gd.get('glRenderer')!r} | webgpu={gd.get('gpuInfo')}")
                except Exception as e:
                    print(f"  [BrowserLeaks WebGL] ERR: {e}")

                # 6. BrowserLeaks WebRTC
                try:
                    r_wr = visit(
                        "https://browserleaks.com/webrtc",
                        "(document.body.innerText.toLowerCase().includes('webrtc') && document.body.innerText.length > 300)",
                        WEBRTC_JS, 20.0, 2.5,
                    )
                    pres["sites"]["webrtc"] = r_wr
                    wd = r_wr.get("data") or {}
                    print(f"  [BrowserLeaks WebRTC] ips={wd.get('ips')} ipv6Leak={wd.get('hasIpv6Leak')}")
                except Exception as e:
                    print(f"  [BrowserLeaks WebRTC] ERR: {e}")

            finally:
                if jf_drv:
                    jf_drv.close()
                api("POST", f"/api/profiles/{pid}/stop", {})
                api("DELETE", f"/api/profiles/{pid}")
            summary[label] = pres

        out_json = tmp_data.parent / "km_live_v550_4browsers_report.json"
        out_json.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved full JSON report to: {out_json}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()
        shutil.rmtree(tmp_data, ignore_errors=True)


if __name__ == "__main__":
    main()
