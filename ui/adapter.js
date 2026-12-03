/* ==========================================================================
   Kameleo Local Rust Edition — Roxy UI Production REST Adapter
   Talks directly to kameleo-server (/api/*) with cryptographic X-Kameleo-Token,
   plus local UI preferences (themes, column layout, proxy pool, 2FA TOTP, colors).
   ========================================================================== */

(function () {
  "use strict";

  const API_TOKEN = document.querySelector('meta[name="kameleo-token"]')?.content || "";
  const LS_EXTRAS_KEY = "kameleo_roxy_ui_extras_v1";

  // Remove bootstrap `?token=...` from the URL bar / browser history once captured from <meta>
  try {
    const u = new URL(window.location.href);
    if (u.searchParams.has("token")) {
      u.searchParams.delete("token");
      window.history.replaceState(null, "", u.pathname + (u.search ? u.search : "") + u.hash);
    }
  } catch {
    // ignore
  }

  const ALLOWED_PROXY_SCHEMES = new Set(["http", "https", "socks5", "ssh"]);

  function hasOwn(obj, key) {
    return obj != null && Object.prototype.hasOwnProperty.call(obj, key);
  }

  function safeMapClone(raw, valueFilter) {
    const out = Object.create(null);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
    for (const k of Object.keys(raw)) {
      const v = raw[k];
      if (!valueFilter || valueFilter(v, k)) {
        Object.defineProperty(out, k, {
          value: v,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
    }
    return out;
  }

  function safeSetProp(obj, key, val) {
    Object.defineProperty(obj, key, {
      value: val,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  // --------------------------------------------------------------------------
  // Roxy-Grade Smart Proxy Parser & Lossless Formatter
  // Supports:
  //   192.168.0.1:8000:user:pass[https://refresh.url]{note}
  //   user:pass@192.168.0.1:8000[https://refresh.url]{note}
  //   socks5://user:pass@us.arxlabs.io:3010/path[https://refresh.url]{note}
  //   socks5://user:p%40ss@[2001:db8::1]:1080
  //   http://1.2.3.4:8080
  // Rejects unsupported schemes like socks4:// clearly (never rewrites to socks5).
  // Preserves passwords containing @, :, {...}, [...] without truncation.
  // --------------------------------------------------------------------------
  function stripHostBrackets(h) {
    const t = String(h || "").trim();
    return t.startsWith("[") && t.endsWith("]") && t.length >= 2 ? t.slice(1, -1) : t;
  }

  function isValidIpv4(s) {
    const parts = s.split(".");
    if (parts.length !== 4) return false;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) return false;
      if (p.length > 1 && p[0] === "0") return false;
      const n = Number(p);
      if (n < 0 || n > 255) return false;
    }
    return true;
  }

  function isValidIpv6(s) {
    if (!s || s.length > 45 || !/^[0-9a-fA-F:.]+$/.test(s)) return false;
    if (s.includes(":::")) return false;
    const dbl = s.split("::");
    if (dbl.length > 2) return false;
    const countSide = (part, allowV4Tail) => {
      if (!part) return 0;
      const segs = part.split(":");
      let groups = 0;
      for (let i = 0; i < segs.length; i++) {
        const seg = segs[i];
        if (!seg) return -1;
        if (allowV4Tail && i === segs.length - 1 && seg.includes(".")) {
          if (!isValidIpv4(seg)) return -1;
          groups += 2;
        } else if (/^[0-9a-fA-F]{1,4}$/.test(seg)) {
          groups += 1;
        } else {
          return -1;
        }
      }
      return groups;
    };
    if (dbl.length === 1) {
      return countSide(dbl[0], true) === 8;
    }
    const left = countSide(dbl[0], false);
    const right = countSide(dbl[1], true);
    return left >= 0 && right >= 0 && left + right < 8;
  }

  function isValidProxyHost(raw) {
    const t = String(raw || "").trim();
    if (!t || t.length > 255) return false;
    if (/[\s\x00-\x1f\x7f]/.test(t)) return false;
    if (t.startsWith("[") || t.endsWith("]")) {
      if (!(t.startsWith("[") && t.endsWith("]") && t.length >= 4)) return false;
      return isValidIpv6(t.slice(1, -1));
    }
    if (t.includes(":")) return isValidIpv6(t);
    if (isValidIpv4(t)) return true;
    if (t.startsWith(".") || t.endsWith(".") || t.includes("..")) return false;
    for (const label of t.split(".")) {
      if (!label || label.length > 63) return false;
      if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)) return false;
    }
    return true;
  }

  function isPlausibleProxyHost(h) {
    const t = String(h || "").trim();
    if (!t || t.startsWith("[") || t.endsWith("]")) return false;
    return isValidProxyHost(t);
  }

  function splitHostPortStrict(raw) {
    let t = String(raw || "").trim();
    if (!t) return { valid: false, host: "", port: 0 };
    // Strip URL path/query/fragment from host:port portion
    const cut = t.search(/[/?#]/);
    if (cut >= 0) t = t.slice(0, cut);
    if (!t) return { valid: false, host: "", port: 0 };

    if (t.startsWith("[")) {
      const close = t.indexOf("]");
      if (close <= 1) return { valid: false, host: "", port: 0 };
      const host = t.slice(1, close).trim();
      const tail = t.slice(close + 1);
      if (!tail.startsWith(":")) return { valid: false, host: "", port: 0 };
      const portStr = tail.slice(1);
      if (!/^\d+$/.test(portStr)) return { valid: false, host: "", port: 0 };
      const port = Number(portStr);
      if (!Number.isInteger(port) || port < 1 || port > 65535 || !isValidIpv6(host)) {
        return { valid: false, host: "", port: 0 };
      }
      return { valid: true, host, port };
    }

    const firstColon = t.indexOf(":");
    const lastColon = t.lastIndexOf(":");
    if (firstColon <= 0 || firstColon !== lastColon) {
      return { valid: false, host: "", port: 0 };
    }
    const host = t.slice(0, lastColon).trim();
    const portStr = t.slice(lastColon + 1);
    if (!/^\d+$/.test(portStr)) return { valid: false, host: "", port: 0 };
    const port = Number(portStr);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || !isPlausibleProxyHost(host)) {
      return { valid: false, host: "", port: 0 };
    }
    return { valid: true, host, port };
  }

  function splitColonOnce(str) {
    const i = str.indexOf(":");
    return i < 0 ? [str, ""] : [str.slice(0, i), str.slice(i + 1)];
  }

  function decodeSafe(s) {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  }

  function parseProxyStringDetailed(raw) {
    let s = String(raw || "").trim();
    if (!s) return { ok: false, value: null, error: "代理字符串为空" };

    // 1. Detect explicit scheme prefix (reject unsupported schemes like socks4:// cleanly!)
    let scheme = "socks5";
    let rest = s;
    const protoM = rest.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/);
    const hasExplicitScheme = Boolean(protoM);
    if (protoM) {
      let sc = protoM[1].toLowerCase();
      if (sc === "socks4" || sc === "socks4a") {
        return {
          ok: false,
          value: null,
          error: `不支持 ${sc} 协议，请使用 socks5 / http / https / ssh`,
        };
      }
      if (sc === "socks5h") sc = "socks5";
      if (!ALLOWED_PROXY_SCHEMES.has(sc)) {
        return {
          ok: false,
          value: null,
          error: `不支持的代理协议 "${sc}"，仅支持 socks5 / http / https / ssh`,
        };
      }
      scheme = sc;
      rest = protoM[2].trim();
    }

    if (!rest) {
      return { ok: false, value: null, error: "缺少代理主机与端口" };
    }

    // 2. Extract optional trailing Roxy [https://refreshUrl] and {note} without truncating passwords!
    let note = "";
    let refreshUrl = "";

    // Case 2a: Explicit [https?://...] optionally followed by {note} at end
    const refAndNoteM = rest.match(/\[(https?:\/\/[^\]]+)\](?:\s*\{([^}]*)\})?\s*$/i);
    if (refAndNoteM) {
      refreshUrl = refAndNoteM[1].trim();
      note = (refAndNoteM[2] || "").trim();
      rest = rest.slice(0, refAndNoteM.index).trim();
    } else {
      // Case 2b: Trailing {note} ONLY when safely outside password:
      //   - after whitespace (`... {note}`), OR
      //   - directly after host:port (`user:pass@host:8080{note}` or `host:8080{note}` or `[::1]:8080{note}`)
      const trailingNoteM = rest.match(/\{([^}]*)\}\s*$/);
      if (trailingNoteM) {
        const before = rest.slice(0, trailingNoteM.index);
        const beforeTrim = before.trimEnd();
        const hadSpaceBefore = before.length !== beforeTrim.length;
        const endsWithHostPort = /(?:^|@)(?:\[[^\]]+\]|[^:@\s/]+):\d+(?:\/[^\s]*)?$/.test(beforeTrim);
        if (hadSpaceBefore || endsWithHostPort) {
          note = trailingNoteM[1].trim();
          rest = beforeTrim;
        }
      }
    }

    let host = "";
    let port = 0;
    let username = "";
    let password = "";
    let matched = false;

    // 2.5. Unambiguous scheme-less colon-delimited `host:port:user:pass`
    //      Must run BEFORE `@` matching when `parts[0]` is a valid IPv4/FQDN and `parts[1]` is a valid port,
    //      so passwords containing BOTH `@` and `:digits` (e.g. `192.168.1.1:8080:alice:p@ss:2026`)
    //      are NEVER hijacked as `user:pass@ss:2026` — while STILL allowing `user.withdot:1234:pass@192.168.1.1:8080`
    //      (where left side is NOT IPv4 and the `@host:port` suffix IS a valid IP/FQDN host:port) to fall through to Pattern A!
    if (!matched && !hasExplicitScheme) {
      const colonParts = rest.split(":");
      let preferUserPassAtHost = false;
      if (rest.includes("@") && !isValidIpv4(colonParts[0])) {
        const lastAt = rest.lastIndexOf("@");
        const tailHp = splitHostPortStrict(rest.slice(lastAt + 1));
        if (tailHp.valid && (isValidIpv4(tailHp.host) || isValidIpv6(tailHp.host) || tailHp.host.includes("."))) {
          preferUserPassAtHost = true;
        }
      }
      if (
        !preferUserPassAtHost &&
        colonParts.length >= 4 &&
        colonParts[0].includes(".") &&
        isPlausibleProxyHost(colonParts[0]) &&
        /^\d+$/.test(colonParts[1]) &&
        Number(colonParts[1]) >= 1 &&
        Number(colonParts[1]) <= 65535
      ) {
        host = colonParts[0].trim();
        port = Number(colonParts[1]);
        username = colonParts[2];
        password = colonParts.slice(3).join(":");
        matched = true;
      }
    }

    // 3. Pattern A: user:pass@host:port[/path]
    //    Scan `@` positions right-to-left so BOTH passwords containing `@` AND URL paths/queries
    //    containing `@` (e.g. `http://admin:1234@10.0.0.1:8080/api/@v2`) parse accurately!
    if (!matched && rest.includes("@")) {
      for (let at = rest.lastIndexOf("@"); at > 0; at = rest.lastIndexOf("@", at - 1)) {
        const left = rest.slice(0, at);
        const right = rest.slice(at + 1);
        const rHp = splitHostPortStrict(right);
        if (rHp.valid) {
          host = rHp.host;
          port = rHp.port;
          const up = splitColonOnce(left);
          username = decodeSafe(up[0]);
          password = decodeSafe(up[1]);
          matched = true;
          break;
        }
      }
    }

    // 4. Pattern B: scheme-less host:port@user:pass (never flip an explicit `scheme://` URL!)
    if (!matched && !hasExplicitScheme && rest.includes("@")) {
      const firstAt = rest.indexOf("@");
      const left = rest.slice(0, firstAt);
      const right = rest.slice(firstAt + 1);
      const lHp = splitHostPortStrict(left);
      if (lHp.valid) {
        host = lHp.host;
        port = lHp.port;
        const up = splitColonOnce(right);
        username = decodeSafe(up[0]);
        password = decodeSafe(up[1]);
        matched = true;
      }
    }

    // 5. Pattern C: Bracketed IPv6 `[2001:db8::1]:1080[/path]` or `[2001:db8::1]:1080:user:pass`
    if (!matched && rest.startsWith("[")) {
      const close = rest.indexOf("]");
      if (close > 1) {
        const candHost = rest.slice(1, close).trim();
        const after = rest.slice(close + 1);
        if (after.startsWith(":") && isValidIpv6(candHost)) {
          const tail = after.slice(1);
          const firstC = tail.indexOf(":");
          const pathCut = tail.search(/[/?#]/);
          if (firstC < 0 || (pathCut >= 0 && pathCut < firstC)) {
            const pClean = pathCut >= 0 ? tail.slice(0, pathCut) : tail;
            if (/^\d+$/.test(pClean)) {
              host = candHost;
              port = Number(pClean);
              matched = true;
            }
          } else {
            const pPart = tail.slice(0, firstC);
            if (/^\d+$/.test(pPart)) {
              host = candHost;
              port = Number(pPart);
              const up = splitColonOnce(tail.slice(firstC + 1));
              username = up[0];
              password = up[1];
              matched = true;
            }
          }
        }
      }
    }

    // 6. Pattern D: Pure `host:port[/path]`
    if (!matched) {
      const hp = splitHostPortStrict(rest);
      if (hp.valid) {
        host = hp.host;
        port = hp.port;
        matched = true;
      }
    }

    // 7. Pattern E: Colon-delimited `host:port:user:pass` (passwords may contain @, :, {...}, [...]!)
    //    or `user:pass:host:port`
    if (!matched) {
      const parts = rest.split(":");
      if (parts.length >= 4) {
        if (
          /^\d+$/.test(parts[1]) &&
          Number(parts[1]) >= 1 &&
          Number(parts[1]) <= 65535 &&
          isPlausibleProxyHost(parts[0])
        ) {
          host = parts[0].trim();
          port = Number(parts[1]);
          username = parts[2];
          password = parts.slice(3).join(":");
          matched = true;
        } else if (
          parts.length === 4 &&
          /^\d+$/.test(parts[3]) &&
          Number(parts[3]) >= 1 &&
          Number(parts[3]) <= 65535 &&
          isPlausibleProxyHost(parts[2])
        ) {
          username = parts[0];
          password = parts[1];
          host = parts[2].trim();
          port = Number(parts[3]);
          matched = true;
        }
      }
    }

    if (!matched || !host || !Number.isInteger(port) || port < 1 || port > 65535) {
      return {
        ok: false,
        value: null,
        error: "无法识别代理格式（需要有效主机与 1–65535 端口，如 socks5://user:pass@host:port）",
      };
    }

    const ipVersion = host.includes(":") ? "ipv6" : "ipv4";
    return {
      ok: true,
      error: "",
      value: {
        scheme,
        host: host.trim(),
        port,
        username: username || "",
        password: password || "",
        refreshUrl,
        note,
        ipVersion,
      },
    };
  }

  function parseProxyString(raw) {
    const r = parseProxyStringDetailed(raw);
    return r.ok ? r.value : null;
  }

  function formatProxyString(px) {
    if (!px || typeof px !== "object") return "";
    const sc = String(px.scheme || "none").trim().toLowerCase();
    const rawHost = String(px.host || "").trim().replace(/^\[|\]$/g, "");
    const port = Number(px.port);
    if (!sc || sc === "none" || !rawHost || !Number.isInteger(port) || port < 1 || port > 65535) {
      return "";
    }
    const hostFmt = rawHost.includes(":") ? `[${rawHost}]` : rawHost;
    const user = String(px.username ?? "");
    const pass = String(px.password ?? "");
    const auth = user || pass ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : "";
    return `${sc}://${auth}${hostFmt}:${port}`;
  }

  // --------------------------------------------------------------------------
  // Pure-JS FIPS 180-4 SHA-1 + RFC 2104 HMAC-SHA1 + RFC 6238 TOTP
  // Works identically with or without WebCrypto (non-HTTPS LAN safe!).
  // --------------------------------------------------------------------------
  function rotl32(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }

  function sha1Bytes(input) {
    const msg = input instanceof Uint8Array ? input : new Uint8Array(input);
    const len = msg.length;
    const bitLenHi = Math.floor(len / 0x20000000) >>> 0;
    const bitLenLo = (len << 3) >>> 0;

    // Pad with 0x80, zeros until length ≡ 56 (mod 64), then 8-byte big-endian bit length
    const paddedLen = (((len + 9) + 63) & ~63);
    const buf = new Uint8Array(paddedLen);
    buf.set(msg, 0);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, bitLenHi, false);
    dv.setUint32(paddedLen - 4, bitLenLo, false);

    let h0 = 0x67452301;
    let h1 = 0xefcdab89;
    let h2 = 0x98badcfe;
    let h3 = 0x10325476;
    let h4 = 0xc3d2e1f0;

    const w = new Uint32Array(80);
    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = dv.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 80; i++) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      }

      let a = h0;
      let b = h1;
      let c = h2;
      let d = h3;
      let e = h4;

      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) {
          f = (b & c) | ((~b) & d);
          k = 0x5a827999;
        } else if (i < 40) {
          f = b ^ c ^ d;
          k = 0x6ed9eba1;
        } else if (i < 60) {
          f = (b & c) | (b & d) | (c & d);
          k = 0x8f1bbcdc;
        } else {
          f = b ^ c ^ d;
          k = 0xca62c1d6;
        }
        const temp = (rotl32(a, 5) + (f >>> 0) + e + k + w[i]) >>> 0;
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
      }

      h0 = (h0 + a) >>> 0;
      h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0;
      h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0;
    }

    const out = new Uint8Array(20);
    const outDv = new DataView(out.buffer);
    outDv.setUint32(0, h0, false);
    outDv.setUint32(4, h1, false);
    outDv.setUint32(8, h2, false);
    outDv.setUint32(12, h3, false);
    outDv.setUint32(16, h4, false);
    return out;
  }

  function hmacSha1(keyInput, msgInput) {
    let key = keyInput instanceof Uint8Array ? keyInput : new Uint8Array(keyInput);
    const msg = msgInput instanceof Uint8Array ? msgInput : new Uint8Array(msgInput);
    if (key.length > 64) key = sha1Bytes(key);

    const kPad = new Uint8Array(64);
    kPad.set(key, 0);

    const inner = new Uint8Array(64 + msg.length);
    const outer = new Uint8Array(64 + 20);
    for (let i = 0; i < 64; i++) {
      inner[i] = kPad[i] ^ 0x36;
      outer[i] = kPad[i] ^ 0x5c;
    }
    inner.set(msg, 64);
    const innerHash = sha1Bytes(inner);
    outer.set(innerHash, 64);
    return sha1Bytes(outer);
  }

  function base32ToBytes(input) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const stripped = String(input || "").toUpperCase().replace(/[\s-]+/g, "");
    if (!stripped) throw new Error("2FA 密钥为空");

    const noPad = stripped.replace(/=+$/, "");
    const padLen = stripped.length - noPad.length;
    if (!noPad || noPad.includes("=")) {
      throw new Error("2FA 密钥 Base32 填充位置无效");
    }
    if (!/^[A-Z2-7]+$/.test(noPad)) {
      throw new Error("2FA 密钥包含非法 Base32 字符（仅允许 A-Z 和 2-7，禁止 0/1/8/9）");
    }
    const rem = noPad.length % 8;
    if (rem === 1 || rem === 3 || rem === 6) {
      throw new Error("2FA 密钥 Base32 长度无效");
    }
    if (padLen > 0 && (stripped.length % 8 !== 0 || padLen > 6)) {
      throw new Error("2FA 密钥 Base32 填充长度无效");
    }

    let bits = 0;
    let value = 0;
    const out = [];
    for (let i = 0; i < noPad.length; i++) {
      const idx = alphabet.indexOf(noPad[i]);
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    if (!out.length) throw new Error("2FA 密钥解码后为空");
    return new Uint8Array(out);
  }

  function parseTotpSecret(rawInput) {
    const raw = String(rawInput || "").trim();
    if (!raw) throw new Error("2FA 密钥为空");

    let secret = raw;
    let period = 30;
    let digits = 6;
    let algorithm = "SHA1";

    if (/^otpauth:\/\//i.test(raw)) {
      let url;
      try {
        url = new URL(raw);
      } catch {
        throw new Error("otpauth:// URI 格式无效");
      }
      const kind = url.hostname.toLowerCase();
      if (kind !== "totp") {
        throw new Error(`仅支持 otpauth://totp/，不支持 otpauth://${kind || "unknown"}/`);
      }
      const qParams = Object.create(null);
      for (const [k, v] of url.searchParams.entries()) {
        const lk = k.toLowerCase();
        if (!(lk in qParams)) qParams[lk] = v;
      }
      secret = (qParams.secret || "").trim();
      if (!secret) throw new Error("otpauth:// URI 缺少 secret 参数");

      const pStr = qParams.period;
      if (pStr !== undefined && pStr !== "") {
        const pNum = Number(pStr);
        if (!Number.isInteger(pNum) || pNum < 1 || pNum > 3600) {
          throw new Error("otpauth:// period 参数无效");
        }
        period = pNum;
      }
      const dStr = qParams.digits;
      if (dStr !== undefined && dStr !== "") {
        const dNum = Number(dStr);
        if (dNum !== 6 && dNum !== 8) {
          throw new Error("otpauth:// digits 仅支持 6 或 8 位");
        }
        digits = dNum;
      }
      const algStr = (qParams.algorithm || "SHA1").trim().toUpperCase().replace("-", "");
      if (algStr !== "SHA1" && algStr !== "SHA256" && algStr !== "SHA512") {
        throw new Error(`不支持的 TOTP 算法: ${algStr}`);
      }
      algorithm = algStr;
    }

    const keyBytes = base32ToBytes(secret);
    return { keyBytes, period, digits, algorithm };
  }

  function validateTotpSecret(rawInput) {
    try {
      const parsed = parseTotpSecret(rawInput);
      return { ok: true, parsed, error: "" };
    } catch (e) {
      return { ok: false, parsed: null, error: e.message || "无效的 2FA 密钥" };
    }
  }

  async function computeTotp(secretInput, timestampSec = null) {
    const nowSec = timestampSec !== null && timestampSec !== undefined
      ? Math.floor(Number(timestampSec))
      : Math.floor(Date.now() / 1000);
    if (!secretInput || !String(secretInput).trim()) {
      const remaining = 30 - (((nowSec % 30) + 30) % 30);
      return { code: "------", remaining, period: 30, valid: false };
    }
    let parsed;
    try {
      parsed = parseTotpSecret(secretInput);
    } catch (e) {
      const remaining = 30 - (((nowSec % 30) + 30) % 30);
      return { code: "INVALID", remaining, period: 30, valid: false, error: e.message };
    }

    const { keyBytes, period, digits, algorithm } = parsed;
    const step = Math.floor(nowSec / period);
    const remaining = period - (((nowSec % period) + period) % period);

    const counterBuf = new ArrayBuffer(8);
    const dv = new DataView(counterBuf);
    const hi = Math.floor(step / 0x100000000) >>> 0;
    const lo = step >>> 0;
    dv.setUint32(0, hi, false);
    dv.setUint32(4, lo, false);

    let sig = null;
    const webCryptoAlg = algorithm === "SHA256" ? "SHA-256" : algorithm === "SHA512" ? "SHA-512" : "SHA-1";
    try {
      if (window.crypto?.subtle) {
        const ck = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: webCryptoAlg }, false, ["sign"]);
        sig = new Uint8Array(await crypto.subtle.sign("HMAC", ck, counterBuf));
      }
    } catch {
      sig = null;
    }

    if (!sig) {
      if (algorithm !== "SHA1") {
        return { code: "INVALID", remaining, period, valid: false, error: `非 HTTPS 环境下仅支持 SHA-1 TOTP（当前为 ${algorithm}）` };
      }
      sig = hmacSha1(keyBytes, new Uint8Array(counterBuf));
    }

    const off = sig[sig.length - 1] & 0x0f;
    const bin =
      ((sig[off] & 0x7f) << 24) |
      ((sig[off + 1] & 0xff) << 16) |
      ((sig[off + 2] & 0xff) << 8) |
      (sig[off + 3] & 0xff);
    const mod = Math.pow(10, digits);
    return {
      code: String(bin % mod).padStart(digits, "0"),
      remaining,
      period,
      digits,
      valid: true,
    };
  }

  function parseCookiesJsonInput(rawText) {
    const trimmed = String(rawText || "").trim();
    if (!trimmed) throw new Error("Cookie JSON 内容为空");
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (e) {
      throw new Error("Cookie JSON 语法错误: " + e.message);
    }
    if (Array.isArray(parsed)) return parsed;
    if (parsed && typeof parsed === "object" && Array.isArray(parsed.cookies)) {
      return parsed.cookies;
    }
    throw new Error('Cookie JSON 必须为数组 [...] 或 {"cookies": [...]} 格式');
  }

  function parseBookmarksHtml(htmlText) {
    const doc = new DOMParser().parseFromString(String(htmlText || ""), "text/html");
    const out = [];
    doc.querySelectorAll("a[href]").forEach((a) => {
      const url = (a.getAttribute("href") || "").trim();
      if (!url || /[\x00-\x1f\s]/.test(url)) return;
      try {
        const parsed = new URL(url);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          out.push({
            id: `bm-${Math.random().toString(36).slice(2, 8)}`,
            title: (a.textContent || url).trim().slice(0, 80),
            url,
          });
        }
      } catch {}
    });
    return out;
  }

  function deepClone(x) {
    return JSON.parse(JSON.stringify(x));
  }

  // 1:1 Roxy Clean Column Defaults (8 airy columns fitting cleanly inside 1400px+)
  const DEFAULT_COLUMNS = [
    { key: "code", label: "编号", width: 204, visible: true, sortable: true },
    { key: "name", label: "窗口名称", width: 200, visible: true, sortable: true },
    { key: "action", label: "操作", width: 138, visible: true, sortable: false },
    { key: "notes", label: "备注", width: 84, visible: true, sortable: false },
    { key: "tags", label: "标签", width: 138, visible: true, sortable: false },
    { key: "folder", label: "项目", width: 128, visible: true, sortable: true },
    { key: "updated", label: "最后更新", width: 156, visible: true, sortable: true },
    { key: "proxy", label: "代理 IP 明细", width: 170, visible: false, sortable: false },
    { key: "kernel", label: "内核 / OS", width: 126, visible: false, sortable: false },
    { key: "other", label: "其他", width: 88, visible: true, sortable: false },
  ];

  function sanitizeColumns(rawCols) {
    const defByKey = new Map(DEFAULT_COLUMNS.map((c) => [c.key, c]));
    if (!Array.isArray(rawCols) || !rawCols.length) return deepClone(DEFAULT_COLUMNS);
    const out = [];
    const seen = new Set();
    for (const item of rawCols) {
      if (!item || typeof item !== "object" || typeof item.key !== "string") continue;
      const def = defByKey.get(item.key);
      if (!def || seen.has(def.key)) continue;
      seen.add(def.key);
      const wNum = Number(item.width);
      const width = Number.isFinite(wNum) ? Math.max(60, Math.min(600, Math.round(wNum))) : def.width;
      const visible = def.key === "name" || def.key === "action"
        ? true
        : (typeof item.visible === "boolean" ? item.visible : def.visible);
      out.push({
        key: def.key,
        label: def.label,
        width,
        visible,
        sortable: def.sortable,
      });
    }
    for (const def of DEFAULT_COLUMNS) {
      if (!seen.has(def.key)) out.push({ ...def });
    }
    return out;
  }

  function sanitizeQuickPrefs(raw, defaults) {
    const base = { ...defaults };
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return base;
    let os = ["windows", "macos", "linux", "android"].includes(raw.os) ? raw.os : base.os;
    let browser = ["chrome", "edge", "firefox", "safari"].includes(raw.browser) ? raw.browser : base.browser;
    if (browser === "safari" && os !== "macos") os = "macos";
    if (browser === "firefox" && os === "android") browser = "chrome";
    return {
      os,
      browser,
      folder: typeof raw.folder === "string" && raw.folder.trim() ? raw.folder.trim() : base.folder,
      prefix: typeof raw.prefix === "string" && raw.prefix.trim() ? raw.prefix.trim() : base.prefix,
      proxy: typeof raw.proxy === "string" ? raw.proxy.trim() : base.proxy,
      autoOpen: Boolean(raw.autoOpen),
    };
  }

  // Clean production defaults (migrating legacy favorites/theme if present)
  function buildDefaultExtras() {
    let legacyFavs = [];
    try {
      legacyFavs = JSON.parse(localStorage.getItem("km_favorites") || "[]");
    } catch {}
    if (!Array.isArray(legacyFavs)) legacyFavs = [];
    legacyFavs = legacyFavs.filter((x) => typeof x === "string" && x);
    let legacyTheme = "light";
    try {
      const t = localStorage.getItem("km_theme");
      if (["light", "dim", "dark"].includes(t)) legacyTheme = t;
    } catch {}
    return {
      theme: legacyTheme,
      density: "normal",
      sidebarCollapsed: false,
      showNotes: false,
      skipRecycleConfirm: false,
      favorites: legacyFavs,
      windowColors: Object.create(null),
      proxyMeta: Object.create(null),
      proxyGeoCache: Object.create(null),
      tagColors: Object.create(null),
      savedViews: [],
      columns: deepClone(DEFAULT_COLUMNS),
      quickPrefs: { os: "windows", browser: "chrome", folder: "Default", prefix: "Quick", proxy: "", autoOpen: false },
      proxyPool: [],
      accounts: [],
      bookmarks: [
        { id: "bm-iphey", title: "IPhey 指纹检测", url: "https://iphey.com" },
        { id: "bm-bleaks", title: "BrowserLeaks WebRTC", url: "https://browserleaks.com/webrtc" },
        { id: "bm-pixel", title: "Pixelscan 体检", url: "https://pixelscan.net" },
      ],
      extensions: [],
      customFolders: [],
      sync: { active: false, masterId: "", selectedIds: [] },
      liveRecycleCache: [],
    };
  }

  function sanitizeExtras(raw) {
    const def = buildDefaultExtras();
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return def;

    const strArr = (v, fb = []) =>
      Array.isArray(v) ? v.filter((x) => typeof x === "string" && x.trim().length > 0) : fb;
    const objArr = (v, fb = []) =>
      Array.isArray(v) ? v.filter((x) => x && typeof x === "object" && !Array.isArray(x)) : fb;

    const savedViews = objArr(raw.savedViews).filter(
      (v) => typeof v.id === "string" && typeof v.name === "string" && v.filters && typeof v.filters === "object"
    );
    const syncRaw = raw.sync && typeof raw.sync === "object" && !Array.isArray(raw.sync) ? raw.sync : {};

    return {
      theme: ["light", "dim", "dark"].includes(raw.theme) ? raw.theme : def.theme,
      density: ["compact", "normal", "relaxed"].includes(raw.density) ? raw.density : def.density,
      sidebarCollapsed: typeof raw.sidebarCollapsed === "boolean" ? raw.sidebarCollapsed : def.sidebarCollapsed,
      showNotes: typeof raw.showNotes === "boolean" ? raw.showNotes : def.showNotes,
      skipRecycleConfirm: typeof raw.skipRecycleConfirm === "boolean" ? raw.skipRecycleConfirm : def.skipRecycleConfirm,
      favorites: strArr(raw.favorites, def.favorites),
      windowColors: safeMapClone(raw.windowColors, (v) => typeof v === "string"),
      proxyMeta: safeMapClone(raw.proxyMeta, (v) => v && typeof v === "object" && !Array.isArray(v)),
      proxyGeoCache: safeMapClone(raw.proxyGeoCache, (v) => v && typeof v === "object" && !Array.isArray(v)),
      tagColors: safeMapClone(raw.tagColors, (v) => typeof v === "string"),
      savedViews,
      columns: sanitizeColumns(raw.columns),
      quickPrefs: sanitizeQuickPrefs(raw.quickPrefs, def.quickPrefs),
      proxyPool: objArr(raw.proxyPool),
      accounts: objArr(raw.accounts),
      bookmarks: Array.isArray(raw.bookmarks) ? objArr(raw.bookmarks) : def.bookmarks,
      extensions: objArr(raw.extensions),
      customFolders: strArr(raw.customFolders),
      sync: {
        active: Boolean(syncRaw.active),
        masterId: typeof syncRaw.masterId === "string" ? syncRaw.masterId : "",
        selectedIds: strArr(syncRaw.selectedIds),
      },
      liveRecycleCache: objArr(raw.liveRecycleCache).filter((x) => typeof x.id === "string" && x.id),
    };
  }

  function loadExtras() {
    try {
      const raw = localStorage.getItem(LS_EXTRAS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        return sanitizeExtras(parsed);
      }
    } catch {}
    return buildDefaultExtras();
  }

  let extras = loadExtras();
  function saveExtras() {
    try {
      localStorage.setItem(LS_EXTRAS_KEY, JSON.stringify(extras));
      localStorage.setItem("km_theme", extras.theme || "light");
      localStorage.setItem("km_favorites", JSON.stringify(extras.favorites || []));
      return true;
    } catch (e) {
      const msg = e?.name === "QuotaExceededError"
        ? "浏览器本地存储空间已满 (QuotaExceededError)，请清理回收站或缓存后重试"
        : (e?.message || "本地存储不可用");
      try {
        window.dispatchEvent(new CustomEvent("kameleo:storage-error", { detail: { message: msg, error: e } }));
      } catch {}
      return false;
    }
  }

  async function apiFetch(path, opts = {}) {
    const headers = opts.headers ? { ...opts.headers } : {};
    if (API_TOKEN) headers["X-Kameleo-Token"] = API_TOKEN;
    const fetchOpts = { ...opts, headers };
    if (opts.json !== undefined) {
      headers["Content-Type"] = "application/json";
      fetchOpts.body = JSON.stringify(opts.json);
      delete fetchOpts.json;
    }
    const resp = await fetch(path, fetchOpts);
    const text = await resp.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!resp.ok) throw new Error((data && data.error) || resp.statusText || `HTTP ${resp.status}`);
    return data;
  }

  async function init() { return "live"; }
  function getMode() { return "live"; }

  async function getHealth() {
    return await apiFetch("/api/health");
  }

  async function listKernels() {
    return await apiFetch("/api/kernels");
  }

  async function installKernel(archivePath) {
    return await apiFetch("/api/kernels/install", { method: "POST", json: { archivePath } });
  }

  async function listProfiles() {
    const res = await apiFetch("/api/profiles");
    const rawFolders = Array.isArray(res.folders) ? res.folders : [];
    const customFolders = Array.isArray(extras.customFolders) ? extras.customFolders : [];
    const folders = Array.from(new Set([...rawFolders, ...customFolders])).filter(Boolean);
    return {
      profiles: Array.isArray(res.profiles) ? res.profiles : [],
      folders,
      recycleBin: Array.isArray(extras.liveRecycleCache) ? extras.liveRecycleCache : [],
    };
  }

  async function getProfile(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}`);
  }

  async function createProfile(payload) {
    return await apiFetch("/api/profiles", { method: "POST", json: payload });
  }

  async function updateProfile(id, payload) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}`, { method: "PUT", json: payload });
  }

  async function patchProfileQuick(id, patch) {
    const full = await getProfile(id);
    const merged = {
      name: patch.name !== undefined ? patch.name : full.name,
      folder: patch.folder !== undefined ? patch.folder : (full.folder || "Default"),
      tags: patch.tags !== undefined ? patch.tags : (Array.isArray(full.tags) ? full.tags : []),
      notes: patch.notes !== undefined ? patch.notes : (full.notes ?? ""),
      fingerprint: patch.fingerprint || full.fingerprint,
      spoofing: patch.spoofing || full.spoofing,
      proxy: patch.proxy || full.proxy,
      browserSettings: patch.browserSettings || full.browserSettings,
    };
    return await updateProfile(id, merged);
  }

  async function moveToRecycle(id) {
    let snapshot = null;
    try {
      snapshot = await getProfile(id);
    } catch (e) {
      throw new Error(`无法获取配置快照，已中止删除以防止无法恢复：${e.message || e}`);
    }
    if (!snapshot || typeof snapshot !== "object" || !snapshot.id) {
      throw new Error("配置快照无效，已中止删除以防止无法恢复");
    }
    await apiFetch(`/api/profiles/${encodeURIComponent(id)}`, { method: "DELETE" });
    extras.liveRecycleCache = Array.isArray(extras.liveRecycleCache) ? extras.liveRecycleCache : [];
    extras.liveRecycleCache.unshift({ ...snapshot, deletedAt: new Date().toISOString() });
    extras.liveRecycleCache = extras.liveRecycleCache.slice(0, 50);
    saveExtras();
    return { ok: true };
  }

  const restoringRecycleIds = new Set();

  async function restoreFromRecycle(id) {
    if (restoringRecycleIds.has(id)) {
      throw new Error("该快照正在恢复中，请勿重复操作");
    }
    extras.liveRecycleCache = Array.isArray(extras.liveRecycleCache) ? extras.liveRecycleCache : [];
    const idx = extras.liveRecycleCache.findIndex((x) => x.id === id);
    if (idx < 0) throw new Error("回收站中未找到该快照");
    const item = extras.liveRecycleCache[idx];
    const payload = {
      name: item.name || "Restored",
      folder: item.folder || "Default",
      tags: Array.isArray(item.tags) ? item.tags : [],
      notes: item.notes ?? "",
      fingerprint: item.fingerprint,
      spoofing: item.spoofing,
      proxy: item.proxy,
      browserSettings: item.browserSettings,
    };
    restoringRecycleIds.add(id);
    try {
      // Only splice & persist AFTER createProfile succeeds so failed restores never lose snapshots!
      const created = await createProfile(payload);
      const curIdx = extras.liveRecycleCache.findIndex((x) => x.id === id);
      if (curIdx >= 0) {
        extras.liveRecycleCache.splice(curIdx, 1);
        saveExtras();
      }
      return created;
    } finally {
      restoringRecycleIds.delete(id);
    }
  }

  async function purgeFromRecycle(id) {
    extras.liveRecycleCache = (extras.liveRecycleCache || []).filter((x) => x.id !== id);
    saveExtras();
    return { ok: true };
  }

  async function emptyRecycleBin() {
    extras.liveRecycleCache = [];
    saveExtras();
    return { ok: true };
  }

  async function duplicateProfile(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}/duplicate`, { method: "POST", json: {} });
  }

  async function startProfile(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}/start`, { method: "POST" });
  }

  async function stopProfile(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}/stop`, { method: "POST" });
  }

  async function stopAllProfiles() {
    return await apiFetch("/api/profiles/stop-all", { method: "POST" });
  }

  async function exportProfile(id) {
    const headers = API_TOKEN ? { "X-Kameleo-Token": API_TOKEN } : {};
    const resp = await fetch(`/api/profiles/${encodeURIComponent(id)}/export`, { headers });
    if (!resp.ok) {
      const text = await resp.text();
      let errMsg = resp.statusText;
      try {
        const parsed = JSON.parse(text);
        if (parsed && parsed.error) errMsg = parsed.error;
      } catch {}
      throw new Error(errMsg || `HTTP ${resp.status}`);
    }
    const blob = await resp.blob();
    const cd = resp.headers.get("content-disposition") || "";
    let filename = `kameleo-profile-${String(id).slice(0, 8)}.kprofile.zip`;
    const utf8Match = cd.match(/filename\*=UTF-8''([^;]+)/i);
    const asciiMatch = cd.match(/filename="([^"]+)"/i) || cd.match(/filename=([^;]+)/i);
    if (utf8Match && utf8Match[1]) {
      try {
        filename = decodeURIComponent(utf8Match[1].trim());
      } catch {}
    } else if (asciiMatch && asciiMatch[1]) {
      filename = asciiMatch[1].trim();
    }
    triggerDownload(blob, filename);
    return { filename };
  }

  async function importZipFile(file) {
    const headers = API_TOKEN ? { "X-Kameleo-Token": API_TOKEN } : {};
    const resp = await fetch("/api/profiles/import", { method: "POST", headers, body: await file.arrayBuffer() });
    const text = await resp.text();
    let data = {};
    try {
      data = JSON.parse(text);
    } catch {}
    if (!resp.ok) throw new Error(data.error || resp.statusText || "导入失败");
    return data;
  }

  async function importLegacy() {
    return await apiFetch("/api/profiles/import-legacy", { method: "POST" });
  }

  async function generateFingerprint(opts) {
    return await apiFetch("/api/fingerprints/generate", { method: "POST", json: opts });
  }

  async function searchFingerprints({ osFamily = "", browserProduct = "", q = "", limit = 24 } = {}) {
    const params = new URLSearchParams({ limit: String(limit) });
    if (osFamily) params.set("osFamily", osFamily);
    if (browserProduct) params.set("browserProduct", browserProduct);
    if (q) params.set("q", q);
    return await apiFetch(`/api/fingerprints/search?${params.toString()}`);
  }

  async function testProxy(px) {
    return await apiFetch("/api/tools/test-proxy", {
      method: "POST",
      json: {
        scheme: String(px.scheme || "none"),
        host: String(px.host || "").trim(),
        port: Number(px.port) || 0,
        username: String(px.username || ""),
        password: String(px.password || ""),
        checkGeoip: px.checkGeoip !== false,
      },
    });
  }

  function cacheProxyGeo(profileId, geo) {
    if (!extras.proxyGeoCache || typeof extras.proxyGeoCache !== "object") {
      extras.proxyGeoCache = Object.create(null);
    }
    if (!geo) {
      if (hasOwn(extras.proxyGeoCache, profileId)) delete extras.proxyGeoCache[profileId];
    } else {
      safeSetProp(extras.proxyGeoCache, profileId, { ...geo, checkedAt: geo.checkedAt || new Date().toISOString() });
    }
    saveExtras();
  }

  async function getCookies(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}/cookies`);
  }

  async function setCookies(id, cookiesInput) {
    let cookies = cookiesInput;
    if (cookies && !Array.isArray(cookies) && typeof cookies === "object" && Array.isArray(cookies.cookies)) {
      cookies = cookies.cookies;
    }
    if (!Array.isArray(cookies)) {
      throw new Error('Cookie 列表必须为 JSON 数组 [...] 或 {"cookies": [...]}');
    }
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}/cookies`, { method: "POST", json: { cookies } });
  }

  async function clearCookies(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}/cookies`, { method: "DELETE" });
  }

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 15000);
  }

  window.RoxyAdapter = {
    DEFAULT_COLUMNS,
    init,
    getMode,
    getHealth,
    listKernels,
    installKernel,
    listProfiles,
    getProfile,
    createProfile,
    updateProfile,
    patchProfileQuick,
    moveToRecycle,
    restoreFromRecycle,
    purgeFromRecycle,
    emptyRecycleBin,
    duplicateProfile,
    startProfile,
    stopProfile,
    stopAllProfiles,
    exportProfile,
    importZipFile,
    importLegacy,
    generateFingerprint,
    searchFingerprints,
    testProxy,
    cacheProxyGeo,
    getCookies,
    setCookies,
    clearCookies,
    isValidProxyHost,
    stripHostBrackets,
    parseProxyString,
    parseProxyStringDetailed,
    formatProxyString,
    parseCookiesJsonInput,
    base32ToBytes,
    hmacSha1,
    parseTotpSecret,
    validateTotpSecret,
    computeTotp,
    parseBookmarksHtml,
    getExtras: () => extras,
    reloadExtras: () => {
      extras = loadExtras();
      return extras;
    },
    saveExtras,
  };
})();
