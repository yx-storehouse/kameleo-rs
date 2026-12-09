/* ==========================================================================
   Kameleo Local Rust Edition — Roxy UI Production REST Adapter
   Talks directly to kameleo-server (/api/*) with cryptographic X-Kameleo-Token,
   plus local UI preferences (themes, column layout, proxy pool, 2FA TOTP, colors).
   ========================================================================== */

(function () {
  "use strict";

  const API_TOKEN = document.querySelector('meta[name="kameleo-token"]')?.content || "";
  const LS_EXTRAS_KEY = "kameleo_roxy_ui_extras_v1";
  const LS_UISTATE_META_KEY = "kameleo_roxy_uistate_meta_v1";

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

  // FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256, pure JS and synchronous like the SHA-1 above: the vault
  // tombstone fingerprints (tombFingerprint) are made while the extras copy is built for localStorage
  // (storageCopy / trackTombs, synchronous, also on pagehide), and WebCrypto is async and absent from
  // plain-http LAN pages.
  const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function rotr32(x, n) {
    return ((x >>> n) | (x << (32 - n))) >>> 0;
  }

  function sha256Bytes(input) {
    const msg = input instanceof Uint8Array ? input : new Uint8Array(input);
    const len = msg.length;
    const paddedLen = (((len + 9) + 63) & ~63);
    const buf = new Uint8Array(paddedLen);
    buf.set(msg, 0);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, Math.floor(len / 0x20000000) >>> 0, false);
    dv.setUint32(paddedLen - 4, (len << 3) >>> 0, false);

    const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const w = new Uint32Array(64);
    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(offset + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
      for (let i = 0; i < 64; i++) {
        const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (k + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (s0 + maj) >>> 0;
        k = g;
        g = f;
        f = e;
        e = (d + t1) >>> 0;
        d = c;
        c = b;
        b = a;
        a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0;
      h[1] = (h[1] + b) >>> 0;
      h[2] = (h[2] + c) >>> 0;
      h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0;
      h[5] = (h[5] + f) >>> 0;
      h[6] = (h[6] + g) >>> 0;
      h[7] = (h[7] + k) >>> 0;
    }

    const out = new Uint8Array(32);
    const outDv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outDv.setUint32(i * 4, h[i], false);
    return out;
  }

  function hmacSha256(keyInput, msgInput) {
    let key = keyInput instanceof Uint8Array ? keyInput : new Uint8Array(keyInput);
    const msg = msgInput instanceof Uint8Array ? msgInput : new Uint8Array(msgInput);
    if (key.length > 64) key = sha256Bytes(key);

    const kPad = new Uint8Array(64);
    kPad.set(key, 0);

    const inner = new Uint8Array(64 + msg.length);
    const outer = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) {
      inner[i] = kPad[i] ^ 0x36;
      outer[i] = kPad[i] ^ 0x5c;
    }
    inner.set(msg, 64);
    outer.set(sha256Bytes(inner), 64);
    return sha256Bytes(outer);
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

  // Column widths: Roxy's ry-table layout (card width 1190.7; checkbox column 52), rebalanced for
  // CJK content. cb + columns = 1189, the inner width of our 1px-bordered card at 1427, where
  // 窗口名称 keeps its full 183. 操作 needs 140: 12 padding + the 88px launch button + 4 gap + a
  // 24px CDP (running) or launch-error icon + 12 padding. 备注 (the "备注" label + eye = 49, or a
  // 24px icon) and 最后更新 (115px of date text) give their spare room to 标签 (a 4-char first tag +
  // a "+NN" chip = 118) and 项目 (a 7-char project pill = 126). app.js applyTableFit() squeezes
  // 窗口名称 and hides 最后更新 when the card is narrower. Recorded in the UI plan §8 ("column
  // widths, amended after S4"): Roxy's 160/107/119/119/155 truncated Chinese tags and projects.
  const DEFAULT_COLUMNS = [
    { key: "code", label: "编号", width: 209, visible: true, sortable: true },
    { key: "name", label: "窗口名称", width: 183, visible: true, sortable: true },
    { key: "action", label: "操作", width: 140, visible: true, sortable: false },
    { key: "notes", label: "备注", width: 85, visible: true, sortable: false },
    { key: "tags", label: "标签", width: 142, visible: true, sortable: false },
    { key: "folder", label: "项目", width: 150, visible: true, sortable: true },
    { key: "updated", label: "最后更新", width: 143, visible: true, sortable: true },
    { key: "proxy", label: "代理 IP 明细", width: 170, visible: false, sortable: false },
    { key: "kernel", label: "内核 / OS", width: 126, visible: false, sortable: false },
    { key: "other", label: "其他", width: 85, visible: true, sortable: false },
  ];

  // Previous default widths: a stored width still equal to the old default for its key was
  // never customised, so it migrates to the new default (additive; still range-clamped). This runs
  // ONCE per stored extras (guarded by extras.colWidthsV2): after it, a width the user sets equal
  // to an old default is kept as chosen.
  const LEGACY_DEFAULT_WIDTHS = Object.freeze(Object.assign(Object.create(null), {
    code: 204, name: 200, action: 138, notes: 84, tags: 138, folder: 128, updated: 156, other: 88,
  }));
  // The plain Roxy widths used before the CJK rebalance (same one-time rule, guarded by
  // extras.colWidthsV3); only the keys whose default changed (action 160 -> 140, notes 107 -> 85,
  // tags 119 -> 142, folder 119 -> 150, updated 155 -> 143).
  const V2_DEFAULT_WIDTHS = Object.freeze(Object.assign(Object.create(null), {
    action: 160, notes: 107, tags: 119, folder: 119, updated: 155,
  }));

  function sanitizeColumns(rawCols, migrateLegacyWidths = false, migrateV2Widths = false) {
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
      let width = Number.isFinite(wNum) ? Math.max(60, Math.min(600, Math.round(wNum))) : def.width;
      if (migrateLegacyWidths && Object.prototype.hasOwnProperty.call(LEGACY_DEFAULT_WIDTHS, def.key) && width === LEGACY_DEFAULT_WIDTHS[def.key]) width = def.width;
      else if (migrateV2Widths && Object.prototype.hasOwnProperty.call(V2_DEFAULT_WIDTHS, def.key) && width === V2_DEFAULT_WIDTHS[def.key]) width = def.width;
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

  // Rows per page offered by the pager (Roxy rowsPerPageOptions); 20 is the default.
  const PAGE_SIZES = Object.freeze([5, 10, 20, 50, 100, 500]);

  // A proxy connection string split into the part that may be stored and shown (scheme, user, host,
  // port, note) and its secrets: the password and the refresh (IP rotation) URL, which often carries
  // the provider's API key. Both go to the vault. A string with neither comes back as it is; one
  // that does not parse only loses a trailing [http(s)://…] group (never stored as text).
  const REFRESH_GROUP_RE = /\[(https?:\/\/[^\]]+)\]/i;
  function splitProxyPassword(raw) {
    const text = String(raw || "").trim();
    const det = parseProxyStringDetailed(text);
    if (!det.ok) {
      const m = text.match(REFRESH_GROUP_RE);
      return m ? { text: text.replace(REFRESH_GROUP_RE, "").replace(/\s{2,}/g, " ").trim(), password: "", refreshUrl: m[1].trim() } : { text, password: "", refreshUrl: "" };
    }
    const v = det.value;
    if (!v.password && !v.refreshUrl) return { text, password: "", refreshUrl: "" };
    const host = v.host.includes(":") ? `[${v.host}]` : v.host;
    const user = v.username ? `${encodeURIComponent(v.username)}@` : "";
    return {
      text: `${v.scheme}://${user}${host}:${v.port}${v.note ? ` {${v.note}}` : ""}`,
      password: v.password,
      refreshUrl: v.refreshUrl || "",
    };
  }

  // The default proxy's vault slot belongs to this browser profile (localStorage), not to its endpoint
  // text: two browsers with the same default proxy each keep their own password, and one of them
  // changing its endpoint never deletes the other's (pwSlot: random, not secret).
  const QP_SLOT_RE = /^qp-[0-9a-z]{8,32}$/;
  function mintQpSlot() {
    try {
      const a = new Uint8Array(8);
      crypto.getRandomValues(a);
      return `qp-${Array.from(a, (b) => b.toString(16).padStart(2, "0")).join("")}`;
    } catch {
      return `qp-${Math.random().toString(36).slice(2, 12).padEnd(10, "0")}`;
    }
  }

  // quickPrefs.proxy never holds the password or the refresh URL: they live in
  // quickPrefs.proxyPassword / proxyRefreshUrl (vault secrets), so the endpoint survives in
  // localStorage even when the vault cannot be read. A full string an older UI stored is split here
  // (qpLegacyText keeps, in memory only, the text it was stored as: its vault keys were built on it).
  let qpLegacyText = "";
  function sanitizeQuickPrefs(raw, defaults) {
    const base = { ...defaults, pwSlot: mintQpSlot() };
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return base;
    let os = ["windows", "macos", "linux", "android"].includes(raw.os) ? raw.os : base.os;
    let browser = ["chrome", "edge", "firefox", "safari"].includes(raw.browser) ? raw.browser : base.browser;
    if (browser === "safari" && os !== "macos") os = "macos";
    if (browser === "firefox" && os === "android") browser = "chrome";
    const rawText = typeof raw.proxy === "string" ? raw.proxy : base.proxy;
    const px = splitProxyPassword(rawText);
    if (px.refreshUrl) {
      // The text an earlier build kept (the refresh URL still in it, only a password split off).
      const det = parseProxyStringDetailed(String(rawText).trim());
      const v = det.ok ? det.value : null;
      const old = v && v.password
        ? `${v.scheme}://${v.username ? `${encodeURIComponent(v.username)}@` : ""}${v.host.includes(":") ? `[${v.host}]` : v.host}:${v.port}${v.refreshUrl ? `[${v.refreshUrl}]` : ""}${v.note ? ` {${v.note}}` : ""}`
        : String(rawText).trim();
      if (old !== px.text) qpLegacyText = old;
    }
    return {
      os,
      browser,
      folder: typeof raw.folder === "string" && raw.folder.trim() ? raw.folder.trim() : base.folder,
      prefix: typeof raw.prefix === "string" && raw.prefix.trim() ? raw.prefix.trim() : base.prefix,
      proxy: px.text,
      proxyPassword: !px.text ? "" : px.password || (typeof raw.proxyPassword === "string" ? raw.proxyPassword : ""),
      proxyRefreshUrl: !px.text ? "" : px.refreshUrl || (typeof raw.proxyRefreshUrl === "string" ? raw.proxyRefreshUrl.trim() : ""),
      autoOpen: Boolean(raw.autoOpen),
      pwSlot: typeof raw.pwSlot === "string" && QP_SLOT_RE.test(raw.pwSlot) ? raw.pwSlot : base.pwSlot,
    };
  }

  // Default preferences for one-click window arrangement and multi-window input synchronizer (v2.3.0+).
  const VALID_ARRANGE_LAYOUTS = new Set(["grid", "horizontal", "vertical", "cascade"]);
  const DEFAULT_SYNC_ARRANGE = Object.freeze({
    layout: "grid",
    cols: null,
    rows: null,
    gap: 8,
    padding: 0,
    monitorIndex: 0,
    monitorMode: "index",
    fillLastRow: false,
    restoreMinimized: true,
    bringToFront: false,
    compensateDwmBorder: true,
  });
  const DEFAULT_SYNC_OPTIONS = Object.freeze({
    mouseClick: true,
    mouseMove: true,
    mouseWheel: true,
    keyboard: true,
    navigation: false,
    jitterDelayMs: 35,
    jitterPx: 2,
    moveThrottleMs: 33,
  });
  function clampInt(val, min, max, fallback) {
    if (val === null || val === undefined || val === "") return fallback;
    const n = Number(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, Math.round(n)));
  }
  function sanitizeSyncArrange(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ...DEFAULT_SYNC_ARRANGE };
    const layout = typeof raw.layout === "string" && VALID_ARRANGE_LAYOUTS.has(raw.layout) ? raw.layout : DEFAULT_SYNC_ARRANGE.layout;
    const colsNum = raw.cols === null || raw.cols === undefined || raw.cols === "" ? null : clampInt(raw.cols, 1, 16, null);
    const rowsNum = raw.rows === null || raw.rows === undefined || raw.rows === "" ? null : clampInt(raw.rows, 1, 16, null);
    return {
      layout,
      cols: colsNum,
      rows: rowsNum,
      gap: clampInt(raw.gap, 0, 64, DEFAULT_SYNC_ARRANGE.gap),
      padding: clampInt(raw.padding, 0, 200, DEFAULT_SYNC_ARRANGE.padding),
      monitorIndex: clampInt(raw.monitorIndex, 0, 64, DEFAULT_SYNC_ARRANGE.monitorIndex),
      monitorMode: raw.monitorMode === "active" ? "active" : "index",
      fillLastRow: Boolean(raw.fillLastRow),
      restoreMinimized: typeof raw.restoreMinimized === "boolean" ? raw.restoreMinimized : DEFAULT_SYNC_ARRANGE.restoreMinimized,
      bringToFront: Boolean(raw.bringToFront),
      compensateDwmBorder: typeof raw.compensateDwmBorder === "boolean" ? raw.compensateDwmBorder : DEFAULT_SYNC_ARRANGE.compensateDwmBorder,
    };
  }
  function sanitizeSyncOptions(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ...DEFAULT_SYNC_OPTIONS };
    return {
      mouseClick: typeof raw.mouseClick === "boolean" ? raw.mouseClick : DEFAULT_SYNC_OPTIONS.mouseClick,
      mouseMove: typeof raw.mouseMove === "boolean" ? raw.mouseMove : DEFAULT_SYNC_OPTIONS.mouseMove,
      mouseWheel: typeof raw.mouseWheel === "boolean" ? raw.mouseWheel : DEFAULT_SYNC_OPTIONS.mouseWheel,
      keyboard: typeof raw.keyboard === "boolean" ? raw.keyboard : DEFAULT_SYNC_OPTIONS.keyboard,
      navigation: typeof raw.navigation === "boolean" ? raw.navigation : DEFAULT_SYNC_OPTIONS.navigation,
      jitterDelayMs: clampInt(raw.jitterDelayMs, 0, 500, DEFAULT_SYNC_OPTIONS.jitterDelayMs),
      jitterPx: clampInt(raw.jitterPx, 0, 12, DEFAULT_SYNC_OPTIONS.jitterPx),
      moveThrottleMs: clampInt(raw.moveThrottleMs, 16, 200, DEFAULT_SYNC_OPTIONS.moveThrottleMs),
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
      colWidthsV2: true,
      colWidthsV3: true,
      pageSize: 20,
      quickPrefs: { os: "windows", browser: "chrome", folder: "Default", prefix: "Quick", proxy: "", proxyPassword: "", proxyRefreshUrl: "", autoOpen: false, pwSlot: mintQpSlot() },
      proxyPool: [],
      accounts: [],
      bookmarks: [
        { id: "bm-iphey", title: "IPhey 指纹检测", url: "https://iphey.com" },
        { id: "bm-bleaks", title: "BrowserLeaks WebRTC", url: "https://browserleaks.com/webrtc" },
        { id: "bm-pixel", title: "Pixelscan 体检", url: "https://pixelscan.net" },
      ],
      extensions: [],
      customFolders: [],
      sync: { active: false, masterId: "", selectedIds: [], arrange: { ...DEFAULT_SYNC_ARRANGE }, options: { ...DEFAULT_SYNC_OPTIONS } },
      liveRecycleCache: [],
      refreshRoute: "auto",
    };
  }

  // Profile ids are lower-case on the engine (2.1.2+; a mixed-case alias names the same profile), so
  // every stored reference to one (favourites, colours, proxy meta / geo, account bindings, sync,
  // legacy snapshots) is kept lower-case and matches the ids the engine returns.
  const normId = (v) => (typeof v === "string" ? v.trim().toLowerCase() : "");

  // A map keyed by profile id with lower-cased keys; when two keys fold together the one already
  // lower-case wins.
  function lowerKeyMap(raw, valueFilter) {
    const src = safeMapClone(raw, valueFilter);
    const out = Object.create(null);
    for (const k of Object.keys(src)) {
      const lk = normId(k);
      if (!lk) continue;
      if (hasOwn(out, lk) && k !== lk) continue;
      safeSetProp(out, lk, src[k]);
    }
    return out;
  }

  // Accounts and proxy-pool entries are keyed by id in the secrets vault: an entry an older UI saved
  // without one gets one now.
  function withItemIds(list, prefix) {
    const seen = new Set();
    for (const it of list) {
      if (typeof it.id !== "string" || !it.id || seen.has(it.id)) {
        it.id = `${prefix}${Math.random().toString(36).slice(2, 9)}`;
      }
      seen.add(it.id);
    }
    return list;
  }

  function sanitizeExtras(raw) {
    const def = buildDefaultExtras();
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return def;

    const strArr = (v, fb = []) =>
      Array.isArray(v) ? v.filter((x) => typeof x === "string" && x.trim().length > 0) : fb;
    const objArr = (v, fb = []) =>
      Array.isArray(v) ? v.filter((x) => x && typeof x === "object" && !Array.isArray(x)) : fb;
    const idArr = (v, fb = []) => Array.from(new Set(strArr(v, fb).map(normId).filter(Boolean)));

    const savedViews = objArr(raw.savedViews).filter(
      (v) => typeof v.id === "string" && typeof v.name === "string" && v.filters && typeof v.filters === "object"
    );
    const syncRaw = raw.sync && typeof raw.sync === "object" && !Array.isArray(raw.sync) ? raw.sync : {};
    const accounts = withItemIds(objArr(raw.accounts), "ac-");
    accounts.forEach((a) => { if (typeof a.profileId === "string") a.profileId = normId(a.profileId); });
    // A refresh URL is a string (a vault secret); anything else is dropped.
    const strRefresh = (o) => { if (o && typeof o === "object" && hasOwn(o, "refreshUrl") && typeof o.refreshUrl !== "string") delete o.refreshUrl; return o; };
    const proxyMeta = lowerKeyMap(raw.proxyMeta, (v) => v && typeof v === "object" && !Array.isArray(v));
    Object.keys(proxyMeta).forEach((k) => strRefresh(proxyMeta[k]));
    const proxyPool = withItemIds(objArr(raw.proxyPool), "px-");
    proxyPool.forEach(strRefresh);

    return {
      theme: ["light", "dim", "dark"].includes(raw.theme) ? raw.theme : def.theme,
      density: ["compact", "normal", "relaxed"].includes(raw.density) ? raw.density : def.density,
      sidebarCollapsed: typeof raw.sidebarCollapsed === "boolean" ? raw.sidebarCollapsed : def.sidebarCollapsed,
      showNotes: typeof raw.showNotes === "boolean" ? raw.showNotes : def.showNotes,
      skipRecycleConfirm: typeof raw.skipRecycleConfirm === "boolean" ? raw.skipRecycleConfirm : def.skipRecycleConfirm,
      favorites: idArr(raw.favorites, def.favorites),
      windowColors: lowerKeyMap(raw.windowColors, (v) => typeof v === "string"),
      proxyMeta,
      proxyGeoCache: lowerKeyMap(raw.proxyGeoCache, (v) => v && typeof v === "object" && !Array.isArray(v)),
      tagColors: safeMapClone(raw.tagColors, (v) => typeof v === "string"),
      savedViews,
      // One-time legacy width migration: only extras saved before the flag existed are migrated.
      columns: sanitizeColumns(raw.columns, raw.colWidthsV2 !== true, raw.colWidthsV3 !== true),
      colWidthsV2: true,
      colWidthsV3: true,
      pageSize: PAGE_SIZES.includes(Number(raw.pageSize)) ? Number(raw.pageSize) : def.pageSize,
      quickPrefs: sanitizeQuickPrefs(raw.quickPrefs, def.quickPrefs),
      proxyPool,
      accounts,
      bookmarks: Array.isArray(raw.bookmarks) ? objArr(raw.bookmarks) : def.bookmarks,
      extensions: objArr(raw.extensions),
      customFolders: strArr(raw.customFolders),
      sync: {
        active: Boolean(syncRaw.active),
        masterId: normId(syncRaw.masterId),
        selectedIds: idArr(syncRaw.selectedIds),
        arrange: sanitizeSyncArrange(syncRaw.arrange),
        options: sanitizeSyncOptions(syncRaw.options),
      },
      // Config-only snapshots kept by the UI before the engine had a recycle bin (read-only legacy:
      // shown as 仅配置快照, restorable through POST /api/profiles; no new ones are added while the
      // engine's /api/trash exists).
      liveRecycleCache: (() => {
        const seen = new Set();
        return objArr(raw.liveRecycleCache).filter((x) => {
          const id = normId(x.id);
          if (!id || seen.has(id)) return false;
          seen.add(id);
          x.id = id;
          return true;
        });
      })(),
      // How 刷新代理 IP reaches the rotation URL (engines with proxyRefreshSystemProxy): "direct" only
      // when chosen; anything else follows the system proxy, the engine's default.
      refreshRoute: raw.refreshRoute === "direct" ? "direct" : def.refreshRoute,
    };
  }

  // The vault marks stored with the extras (see storageCopy): null when the stored extras predate them.
  let loadedMarks = null;
  // Keys of removed items whose vault secrets are still to be deleted (see storageCopy).
  let loadedTombs = [];
  // The fingerprints stored with some of them (vaultTombsFp, see tombFingerprint): key -> fp.
  let loadedTombFp = new Map();
  // An older UI kept the whole default proxy (with its password) in the vault and dropped the "proxy"
  // key from the stored quick prefs: until the vault is read, quick create cannot know its proxy.
  let retiredQpStripped = false;
  // The stored default proxy had no vault slot id yet (an earlier build): one was made at load and
  // is written back at once, so the next load finds the password under the same slot.
  let qpSlotMinted = false;
  function loadExtras() {
    loadedMarks = null;
    loadedTombs = [];
    loadedTombFp = new Map();
    qpSlotMinted = false;
    try {
      const raw = localStorage.getItem(LS_EXTRAS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        // Both stored forms count against VAULT_TOMBS_MAX together; a key stored in both is taken
        // with its fingerprint (the form that deletes less).
        if (parsed && typeof parsed === "object" && Array.isArray(parsed.vaultTombsFp)) {
          for (const e of parsed.vaultTombsFp) {
            if (Array.isArray(e) && e.length === 2 && typeof e[0] === "string" && e[0] && typeof e[1] === "string" && TOMB_FP_RE.test(e[1])) loadedTombFp.set(e[0], e[1]);
          }
        }
        if (parsed && typeof parsed === "object" && (Array.isArray(parsed.vaultTombs) || loadedTombFp.size)) {
          const plain = Array.isArray(parsed.vaultTombs) ? parsed.vaultTombs.filter((k) => typeof k === "string" && k && !loadedTombFp.has(k)) : [];
          loadedTombs = [...plain, ...loadedTombFp.keys()].slice(-VAULT_TOMBS_MAX);
        }
        if (parsed && typeof parsed === "object" && Array.isArray(parsed.vaultMarks)) {
          loadedMarks = new Set(parsed.vaultMarks.filter((k) => typeof k === "string" && k));
        } else if (parsed && typeof parsed === "object" && parsed.quickPrefs && typeof parsed.quickPrefs === "object"
          && !Object.prototype.hasOwnProperty.call(parsed.quickPrefs, "proxy")) {
          retiredQpStripped = true;
        }
        const out = sanitizeExtras(parsed);
        const storedSlot = parsed && typeof parsed === "object" && parsed.quickPrefs && typeof parsed.quickPrefs === "object" ? parsed.quickPrefs.pwSlot : undefined;
        if (String(out.quickPrefs?.proxy || "").trim() && storedSlot !== out.quickPrefs.pwSlot) qpSlotMinted = true;
        adaptQpKeys(out);
        return out;
      }
      loadedMarks = new Set(); // nothing stored yet: nothing of ours can be in the vault
    } catch {}
    return buildDefaultExtras();
  }

  // The vault key of the default proxy's password: this browser's slot id plus the endpoint (a
  // password saved for one endpoint is never filled into another). An earlier build keyed it by the
  // endpoint alone (shared by every browser with that endpoint): such a key is only read (adopted),
  // never written or deleted from here, since another browser may still rely on it.
  const qpSlotId = (qp) => `${qp.pwSlot} ${String(qp.proxy || "").trim()}`;
  const qpEndpointKey = (qp) => JSON.stringify(["qp", String(qp.proxy || "").trim(), "proxyPassword"]);
  const isQpKey = (k) => typeof k === "string" && k.startsWith('["qp",');

  // Marks / tombstones an earlier build stored under the endpoint-only key: the mark moves to this
  // browser's slot; a tombstone of a key that is not this browser's slot is dropped (deleting it
  // would remove another browser's password).
  // An earlier build kept the refresh URL in the endpoint text (qpLegacyText): its keys were built
  // on that text; a mark under one moves to the key of the text without it.
  function adaptQpKeys(ex) {
    const qp = ex.quickPrefs;
    const ep = qp && typeof qp === "object" ? String(qp.proxy || "").trim() : "";
    if (loadedMarks && ep && QP_SLOT_RE.test(String(qp.pwSlot || ""))) {
      const olds = [qpEndpointKey(qp)];
      if (qpLegacyText) olds.push(qpEndpointKey({ proxy: qpLegacyText }), JSON.stringify(["qp", qpSlotId({ pwSlot: qp.pwSlot, proxy: qpLegacyText }), "proxyPassword"]));
      if (olds.some((k) => loadedMarks.has(k))) loadedMarks.add(JSON.stringify(["qp", qpSlotId(qp), "proxyPassword"]));
    }
    const mine = qp && typeof qp === "object" ? `${qp.pwSlot} ` : "\u0000";
    loadedTombs = loadedTombs.filter((k) => {
      if (!isQpKey(k)) return true;
      try { const id = JSON.parse(k)[1]; return typeof id === "string" && id.startsWith(mine); } catch { return false; }
    });
  }

  // --------------------------------------------------------------------------
  // Secrets: account passwords, 2FA seeds, proxy-pool passwords, proxy refresh (IP rotation) URLs
  // (windows' proxyMeta, pool entries, the quick-create default proxy) and the proxy passwords inside
  // legacy recycle snapshots are kept in memory (extras, as before, so every reader works unchanged)
  // and in the engine's DPAPI-encrypted vault (/api/vault), never in localStorage: saveExtras()
  // writes a copy without them. Values an older UI left in localStorage are migrated on the first
  // load and only dropped from localStorage once a vault PUT holding them succeeded. Without a vault
  // (an older engine answering 404/405, or no answer) they stay in memory only, with one warning.
  // localStorage keeps, next to the extras, the (non-secret) keys of the fields that hold a secret
  // (vaultMarks): while the vault cannot be read, such a field is known to be "not loaded" rather
  // than empty, so nothing acts on it as if there were no secret (secretPending).
  // --------------------------------------------------------------------------
  const VAULT_NS = "kameleoUi"; // our part of the opaque vault object (other keys are kept as they are)
  const VAULT_SCHEMA = 1;
  const VAULT_RETRY_MS = 30000; // after a failed read / write (not a missing route) the vault is tried again
  const VAULT_CONFLICT_MAX = 6; // automatic re-tries after repeated 409s, with a growing pause
  const VAULT_TOMBS_MAX = 1000; // removed-item keys kept until a vault write deletes their secrets
  const VAULT_SEEN_TAGS_MAX = 16; // per-key HMAC tags of values seen/written this session (oldest dropped)
  const VAULT_SEEN_KEYS_MAX = 4096; // total keys tracked in vault.seenVals (oldest-touched dropped)
  const TOMB_FP_RE = /^[0-9a-f]{32}$/; // a stored tombstone fingerprint (tombFingerprint)
  // A key an earlier build of this UI used (the whole quick-create proxy string): adopted on read,
  // then deleted from the vault.
  const RETIRED_QP_KEY = JSON.stringify(["qp", "default", "proxy"]);
  const vault = {
    state: "idle", // idle | loading | ready | unavailable
    permanent: false, // unavailable for good (the engine has no vault / refuses this page)
    noVault: false, // the engine has no vault at all (404 / 405 / 501): only marked fields can be pending
    version: 0,
    // Engines with health.vaultRev (v2.1.5+) also name the vault file (rev) and its lineage (epoch),
    // see noteVaultRev. Memory only: never stored, shown or logged (the epoch keys the tombstone
    // fingerprints). revHeld: this page holds the rev the last answer of the engine gave (null too:
    // "no file"), so its writes send it as baseRev. epoch: the lineage vault.known belongs to (null:
    // unknown, no file, an unclaimed file or an older engine).
    rev: null,
    revHeld: false,
    epoch: null,
    known: new Map(), // secret key -> value: what the vault holds as far as this page knows (= the merge base)
    everRead: false, // vault.known came from a read (a later load after an outage merges against it)
    // A re-read found the vault older than this page knew it (reset / an older copy, vaultWentBack):
    // no prune until this page's secrets were written into it again (then a notice says so).
    wentBack: false,
    foreign: Object.create(null), // other top-level keys of the vault object (kept on every PUT)
    localSlots: new Set(), // slot keys of the items present here at the last sync (removal = delete)
    // Tombstones: keys of items removed on this page (or by a page sharing its localStorage) before a
    // vault write could delete their secrets; stored with the extras (names only) until one does.
    // Keys this page never had (another browser's items) are never deleted.
    prune: new Set(),
    // Fingerprints of tombstones (tombFingerprint), stored with them in vaultTombsFp. tombFp: the ones
    // loaded from the stored copy (an earlier page session, or another tab of this origin): such a
    // tombstone deletes its key only while the vault still holds the value it was made for
    // (tombVerdict). ownFp: the ones of this page's own tombstones (fingerprintOwn; stored copy stays
    // a single fingerprint for the last/matched value, so after a reload only that one value deletes).
    // own: every tombstone of this page's own -> the lineage (epoch) its fingerprint was made under,
    // null when none was known (memory only; never stored next to the fingerprint). In memory this
    // page checks its own against that fingerprint AND against seenVals (every value this page has
    // seen or written for that key during this session): both the last removed value and any older
    // value this page saw earlier are deleted across lineage changes (and the stored fingerprint then
    // moves to that copy's lineage, see fetchVault); a value this page never saw (saved elsewhere
    // since, or an older backup value this page never saw) is kept and adopted.
    tombFp: new Map(),
    ownFp: new Map(),
    own: new Map(),
    seen: new Set(), // slot keys of the items this page holds (a key gone from here becomes a tombstone)
    // Per-key HMAC tags (under per-page random SEEN_TAG_KEY, memory only; never stored, shown or
    // logged) of every non-empty string value this page has seen or written during this session
    // (initial/legacy extras, saves, reads, merges, adoption, writes, deletions). Capped at
    // VAULT_SEEN_TAGS_MAX per key and VAULT_SEEN_KEYS_MAX keys total (oldest dropped; recency
    // refreshed on re-see). Incoming reads are tagged only AFTER deletion checks finish.
    seenVals: new Map(),
    // This browser's keys an earlier build wrote (the refresh URL still in the default proxy's text):
    // deleted at the next write once adopted (memory only, never stored with the extras).
    retire: new Set(),
    // Keys this page deleted itself during this page session (memory only, never stored): a secret
    // field cleared here, an item / window record removed here, a tombstone applied by this page's
    // write. A vault that went back (vaultWentBack: an older copy whose version is lower or another
    // lineage) still holds them, but this page's deletion stands for any value in seenVals: not
    // filled in, not adopted, deleted again by the next write. A key leaves this set once this page
    // holds a value for it again (typed here, or another page's newer value taken by a merge, or a
    // never-seen value in another lineage); its seenVals tags stay in case it is cleared again later.
    // Deletions made by other pages (reached here by a merge) and the load-time prune's orphans are
    // not in it: a restored backup may bring those back.
    cleared: new Set(),
    syncedSig: "", // collectSecrets() signature at the last sync
    legacy: null, // Map key -> value: plaintext still in localStorage, not yet confirmed in the vault
    legacyCount: 0,
    marks: new Set(), // keys of the fields holding a secret (stored with the extras, never the values)
    marksKnown: false, // false: the stored extras predate the marks (any empty field may be vaulted)
    timer: 0,
    busy: false,
    again: false,
    warned: false,
    retryAt: 0,
    retryTimer: 0,
    conflicts: 0,
    conflictTimer: 0,
    loadPromise: null,
    qpLostKey: "", // the default proxy's slot: marked as holding a password, but the readable vault lacks it
  };

  // Every secret field of an extras object: { key, obj, field }. The key names the item kind, its id
  // and the field (JSON, so no id can collide with another key).
  function secretSlots(ex) {
    const out = [];
    const add = (kind, id, obj, field, isSecret = null) => {
      if (typeof id === "string" && id && obj && typeof obj === "object") out.push({ key: JSON.stringify([kind, id, field]), obj, field, isSecret });
    };
    // The quick-create default proxy's password, keyed by this browser's slot id and the rest of the
    // string (not secret): a password saved for one endpoint is never filled into another, and
    // another browser's identical endpoint is another key (qpSlotId).
    const qp = ex?.quickPrefs;
    if (qp && typeof qp === "object" && typeof qp.proxy === "string" && qp.proxy.trim()) {
      if (!QP_SLOT_RE.test(String(qp.pwSlot || "")) && ex === extras) qp.pwSlot = mintQpSlot();
      if (QP_SLOT_RE.test(String(qp.pwSlot || ""))) {
        add("qp", qpSlotId(qp), qp, "proxyPassword");
        add("qp", qpSlotId(qp), qp, "proxyRefreshUrl");
      }
    }
    (Array.isArray(ex?.accounts) ? ex.accounts : []).forEach((a) => {
      if (!a || typeof a !== "object") return;
      add("acct", a.id, a, "password");
      add("acct", a.id, a, "secret2fa");
    });
    (Array.isArray(ex?.proxyPool) ? ex.proxyPool : []).forEach((p) => {
      if (!p || typeof p !== "object") return;
      add("pool", p.id, p, "password");
      add("pool", p.id, p, "refreshUrl");
    });
    // A window's proxy refresh (IP rotation) URL: provider links often carry an API key.
    const pm = ex?.proxyMeta;
    if (pm && typeof pm === "object") {
      for (const id of Object.keys(pm)) {
        const m = pm[id];
        if (m && typeof m === "object" && !Array.isArray(m)) add("pmeta", id, m, "refreshUrl");
      }
    }
    (Array.isArray(ex?.liveRecycleCache) ? ex.liveRecycleCache : []).forEach((s) => {
      if (s && typeof s === "object" && s.proxy && typeof s.proxy === "object" && !Array.isArray(s.proxy)) add("snap", s.id, s.proxy, "password");
    });
    return out;
  }

  const slotHolds = (s, v) => typeof v === "string" && v !== "" && (!s.isSecret || s.isSecret(v));

  function collectSecrets(ex) {
    const m = new Map();
    for (const s of secretSlots(ex)) {
      const v = s.obj[s.field];
      if (slotHolds(s, v)) m.set(s.key, v);
    }
    return m;
  }

  const secretsSig = (m) => JSON.stringify(Array.from(m.entries()).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)));

  // Fills the secret fields that are empty here from `m` (a value typed here wins over the vault's).
  // `skip(key)` true: that field stays as it is (emptied on purpose, see vaultWentBack).
  function applySecrets(ex, m, skip = null) {
    let n = 0;
    for (const s of secretSlots(ex)) {
      const cur = s.obj[s.field];
      if ((typeof cur !== "string" || !cur) && m.has(s.key) && !(skip && skip(s.key))) {
        const v = m.get(s.key);
        s.obj[s.field] = v;
        if (ex === extras) noteSeenVal(s.key, v);
        n++;
      }
    }
    return n;
  }

  // A window's rotation URL saved from another browser profile (another browser, localhost vs
  // 127.0.0.1, the desktop app on a fallback port, cleared site data, a new portable folder: each has
  // its own localStorage) has no proxy meta record here, hence no slot: it would be invisible (刷新代理
  // IP / 复制刷新链接 off, an empty drawer field), and saving that window's drawer would make an empty
  // record whose next vault write deletes the URL for every browser. So every ["pmeta", <id>,
  // "refreshUrl"] entry of the vault whose window has no record here gets one (prototype-safe, filled
  // with the vault's value as applySecrets would; filled at once, so a merge after a conflict never
  // reads the new record as "emptied here"). From then on it is a slot like any other: marked in
  // vaultMarks, never written to localStorage (storageCopy), kept or changed by a save here. Never a
  // key this page removed (a tombstone: a window purged or a URL cleared here stays so) or is
  // retiring, nor a key this page deleted itself (vault.cleared: a vault that went back still holds
  // it; a newer value another page saved since leaves that set in the merge, or in vaultWentBack for
  // a vault of another lineage, which then adopt it).
  // A window deleted elsewhere is adopted too: the once-per-load prune deletes its entry from the
  // vault and forgets the record. Called whenever vault.known is read from the engine (fetchVault),
  // after a merge (mergeAfterConflict) and on reloadExtras. Returns the number of records made.
  // Cross-browser SQLite ui_state helpers (declared before adoptWindowRefreshUrls/currentMarks to
  // avoid TDZ during early writeExtras()). Always empty on engines without health.uiState (<= v2.2.0).
  const pendingRemoteMarks = new Set(); // server vaultMarks for existing empty slots awaiting vault fetch
  const remotelyRemovedSlots = new Map(); // vaultKey -> stale vault.known value at remote ui_state delete

  function adoptWindowRefreshUrls(ex, skipKeys = null) {
    if (!ex || typeof ex !== "object") return 0;
    let n = 0;
    for (const [k, v] of vault.known) {
      if (typeof v !== "string" || !v || vault.prune.has(k) || vault.retire.has(k)) continue;
      if (skipKeys && skipKeys.has(k)) continue;
      if (ex === extras && remotelyRemovedSlots.has(k)) {
        if (remotelyRemovedSlots.get(k) === v) continue;
        remotelyRemovedSlots.delete(k); // newer value written elsewhere -> allow adopting
      }
      let p = null;
      try { p = JSON.parse(k); } catch {}
      if (!Array.isArray(p) || p.length !== 3 || p[0] !== "pmeta" || p[2] !== "refreshUrl") continue;
      const id = p[1];
      // Only the exact key a record here would have (lower-case id, as secretSlots builds it).
      if (typeof id !== "string" || !id || normId(id) !== id || JSON.stringify(["pmeta", id, "refreshUrl"]) !== k) continue;
      if (vault.cleared.has(k)) continue;
      if (!ex.proxyMeta || typeof ex.proxyMeta !== "object" || Array.isArray(ex.proxyMeta)) ex.proxyMeta = Object.create(null);
      if (hasOwn(ex.proxyMeta, id)) continue; // this page's own record (its value, or its removal) wins
      safeSetProp(ex.proxyMeta, id, { refreshUrl: v });
      // Held here from now on, at once (not at the next trackTombs): a removal before that (an unbind
      // while the prune's re-read awaits the window ids) is then a tombstone, not lost.
      if (ex === extras) { vault.seen.add(k); noteSeenVal(k, v); }
      n++;
    }
    return n;
  }

  // The keys of the fields that hold a secret: the ones with a value here, plus (until the vault was
  // read) the marked ones whose value has not been loaded.
  // A default-proxy password found missing from a readable vault keeps its mark (qpLostKey), so a
  // later load knows it too and quick create keeps refusing until a password is entered again.
  function currentMarks(ex) {
    const out = new Set();
    for (const s of secretSlots(ex)) {
      const keepRemote = ex === extras && pendingRemoteMarks.has(s.key) && !vault.cleared.has(s.key) && !vault.prune.has(s.key);
      if (slotHolds(s, s.obj[s.field]) || (vault.state !== "ready" && vault.marks.has(s.key)) || (s.key === vault.qpLostKey) || keepRemote) out.add(s.key);
    }
    return out;
  }

  // The copy of extras that goes to localStorage: no secrets, except plaintext an older UI already
  // stored there that the vault has not confirmed yet (left exactly as it was, never a new value).
  // It carries the marks (key names only) once they are known.
  function storageCopy(ex) {
    const eqp = ex?.quickPrefs;
    if (eqp && typeof eqp === "object" && !QP_SLOT_RE.test(String(eqp.pwSlot || ""))) eqp.pwSlot = mintQpSlot();
    if (ex === extras) syncStoredRoute();
    const copy = JSON.parse(JSON.stringify(ex));
    delete copy.vaultMarks;
    delete copy.vaultTombs;
    delete copy.vaultTombsFp;
    if (ex === extras) trackTombs();
    for (const s of secretSlots(copy)) {
      if (!hasOwn(s.obj, s.field) || !slotHolds(s, s.obj[s.field])) continue;
      if (ex === extras) noteSeenVal(s.key, s.obj[s.field]);
      if (vault.legacy && vault.legacy.has(s.key) && vault.legacy.get(s.key) === s.obj[s.field]) continue;
      delete s.obj[s.field];
    }
    // A default-proxy password / refresh URL without its proxy is no slot: never stored either.
    const cq = copy.quickPrefs;
    if (cq && typeof cq === "object" && !String(cq.proxy || "").trim()) {
      delete cq.proxyPassword;
      delete cq.proxyRefreshUrl;
    }
    // A default-proxy refresh URL an earlier build kept in the endpoint text stays there, exactly as
    // it was, until the vault holds it (the next load then finds that build's vault keys again).
    if (qpLegacyText && vault.legacy && cq && typeof cq === "object" && typeof cq.proxyRefreshUrl === "string") {
      const k = JSON.stringify(["qp", qpSlotId(cq), "proxyRefreshUrl"]);
      if (vault.legacy.get(k) === cq.proxyRefreshUrl && splitProxyPassword(qpLegacyText).text === String(cq.proxy || "").trim()) {
        cq.proxy = qpLegacyText;
        delete cq.proxyRefreshUrl;
      }
    }
    if (ex === extras) {
      vault.marks = currentMarks(ex);
      if (vault.state === "ready") vault.marksKnown = true;
    }
    if (vault.marksKnown) copy.vaultMarks = Array.from(ex === extras ? vault.marks : currentMarks(ex)).sort();
    // A fingerprinted tombstone goes to vaultTombsFp, never to vaultTombs: v2.1.4 and older UIs read
    // only vaultTombs and would delete its key whatever the vault holds by then (a downgrade leaves
    // an orphan instead). One of this page's own made under a lineage that held no value for its key
    // is not stored at all: it has nothing to delete (a value there later was saved elsewhere).
    if (vault.prune.size) {
      const plain = [];
      const fps = [];
      for (const k of vault.prune) {
        const fp = vault.tombFp.get(k) || vault.ownFp.get(k);
        if (fp) fps.push([k, fp]);
        else if (!vault.own.get(k)) plain.push(k);
      }
      if (plain.length) copy.vaultTombs = plain;
      if (fps.length) copy.vaultTombsFp = fps;
    }
    return copy;
  }

  // An item that held a secret field and is gone now (account / pool entry deleted, snapshot restored
  // or purged, default proxy changed) leaves a tombstone: its vault secret is deleted at the next
  // write, even if it was removed while the vault could not be written (an outage, before the first
  // read, or the page closed meanwhile). An item that comes back is no tombstone.
  // A tombstone made here gets a fingerprint of the value the vault holds for its key as this page
  // knows it (fingerprintOwn): if it is stored and this page closes before a write applies it, the
  // next page applies it only to that same value (tombVerdict).
  function trackTombs() {
    const now = new Set(secretSlots(extras).map((s) => s.key));
    for (const k of vault.seen) {
      if (now.has(k)) continue;
      vault.prune.add(k);
      vault.tombFp.delete(k); // this page's own from now on
      fingerprintOwn(k);
    }
    for (const k of now) dropTomb(k);
    vault.seen = now;
    if (vault.prune.size > VAULT_TOMBS_MAX) Array.from(vault.prune).slice(0, -VAULT_TOMBS_MAX).forEach(dropTomb);
  }

  // The fingerprint of this page's own tombstone k: of the value the vault holds for k as this page
  // knows it, under the lineage that value belongs to (kept in vault.own). Without a lineage (an
  // engine without vaultRev, an unclaimed file, before the first read) it stays a plain one (null:
  // deletes as before) until a read of a lineage (fetchVault) or this page's own write in flight
  // when it was made (markVaultSynced) gives it one. A lineage without a value for k leaves nothing
  // to delete: no fingerprint, never stored, and a value saved there later is kept.
  function fingerprintOwn(k) {
    const ep = typeof vault.epoch === "string" && vault.epoch ? vault.epoch : null;
    const v = vault.known.get(k);
    if (typeof v === "string" && v) noteSeenVal(k, v);
    vault.own.set(k, ep);
    if (ep && typeof v === "string") vault.ownFp.set(k, tombFingerprint(ep, k, v));
    else vault.ownFp.delete(k);
  }

  // A tombstone that is done (applied, dropped by a merge, its item back): with its fingerprint.
  function dropTomb(k) {
    vault.prune.delete(k);
    vault.tombFp.delete(k);
    vault.ownFp.delete(k);
    vault.own.delete(k);
  }

  // Per-page random key (memory only; never stored, logged, exposed or shown) for HMAC tags of
  // values this page has seen or written (vault.seenVals). Plaintext values are never stored there.
  const SEEN_TAG_KEY = `${mintQpSlot()}-${mintQpSlot()}`;
  function noteSeenVal(k, v) {
    if (typeof k !== "string" || !k || typeof v !== "string" || !v) return;
    let tags = vault.seenVals.get(k);
    if (tags) vault.seenVals.delete(k); // refresh key recency
    else tags = new Set();
    vault.seenVals.set(k, tags);
    const tag = tombFingerprint(SEEN_TAG_KEY, k, v);
    if (tags.has(tag)) tags.delete(tag); // refresh value recency
    tags.add(tag);
    while (tags.size > VAULT_SEEN_TAGS_MAX) tags.delete(tags.values().next().value);
    if (vault.seenVals.size > VAULT_SEEN_KEYS_MAX) {
      let drop = null;
      for (const ck of vault.seenVals.keys()) {
        if (!vault.cleared.has(ck) && !vault.own.has(ck)) { drop = ck; break; }
      }
      vault.seenVals.delete(drop !== null ? drop : vault.seenVals.keys().next().value);
    }
  }
  function noteSeenMap(m) {
    if (!m) return;
    for (const [k, v] of m) noteSeenVal(k, v);
  }
  function hasSeenVal(k, v) {
    if (typeof v !== "string" || !v) return false;
    const tags = vault.seenVals.get(k);
    return Boolean(tags && tags.has(tombFingerprint(SEEN_TAG_KEY, k, v)));
  }
  // Called only AFTER deletion checks (settleFpTombs, vaultWentBack / mergeAfterConflict) finish on
  // vault.known: records observed values into seenVals without tagging unchecked entries still held
  // under vault.cleared or vault.prune (e.g. an unclaimed file with unknown lineage), while
  // refreshing recency for entries already seen.
  function noteSeenVault() {
    for (const [k, v] of vault.known) {
      if (vault.cleared.has(k) || vault.prune.has(k)) {
        if (hasSeenVal(k, v)) noteSeenVal(k, v);
        continue;
      }
      noteSeenVal(k, v);
    }
  }
  function noteCleared(k, ...values) {
    vault.cleared.add(k);
    for (const v of values) noteSeenVal(k, v);
  }

  // fp of a tombstone: the first 16 bytes (hex) of HMAC-SHA256 keyed with the vault's lineage id
  // (epoch, UTF-8) over key "\u0000" value. Without the epoch (only inside the encrypted vault and the
  // token-guarded /api/vault answers, never stored next to it) it tells nothing about the value.
  function tombFingerprint(epoch, key, value) {
    const enc = new TextEncoder();
    const mac = hmacSha256(enc.encode(epoch), enc.encode(`${key}\u0000${value}`));
    return Array.from(mac.subarray(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  // What tombstone k does against the vault as this page holds it (vault.known, of lineage
  // vault.epoch): "delete" its key; "done" when there is nothing to delete (the key is gone) or the
  // key holds a value this tombstone does not cover (kept); "pending" while that cannot be told yet
  // (neither deleted nor dropped).
  // - From the stored copy, fingerprinted (vault.tombFp): compared under the vault's current lineage,
  //   so a fingerprint made under another one never matches (only that single stored value deletes
  //   after a reload); "pending" while the lineage is unknown (an unclaimed file, an engine without
  //   vaultRev).
  // - This page's own (vault.own): deletes when the vault holds the fingerprinted value (under the
  //   lineage it was made under) OR any value this page has seen or written for k during this page
  //   session (seenVals), whatever lineage the vault has by now (in the same lineage,
  //   mergeAfterConflict still drops the tombstone if another page changed k since base); a value
  //   this page never saw (saved elsewhere since, or an older backup value never seen here) is "done".
  // - Without a fingerprint (stored by v2.1.4 or older, or made while no lineage was known):
  //   "delete", as before.
  function tombVerdict(k) {
    if (vault.own.has(k)) {
      const ep = vault.own.get(k);
      if (ep === null) return "delete";
      if (!vault.known.has(k)) return "done";
      const cur = vault.known.get(k);
      const fp = vault.ownFp.get(k);
      return (fp && tombFingerprint(ep, k, cur) === fp) || hasSeenVal(k, cur) ? "delete" : "done";
    }
    const fp = vault.tombFp.get(k);
    if (!fp) return "delete";
    if (!vault.known.has(k)) return "done";
    if (typeof vault.epoch !== "string" || !vault.epoch) return "pending";
    return tombFingerprint(vault.epoch, k, vault.known.get(k)) === fp ? "delete" : "done";
  }

  // The tombstones the vault as read (or just written, e.g. a write that claimed an unclaimed file)
  // settles as "done" leave, here and in the stored copy, so the value they leave is adopted / kept
  // like any other (nor is it deleted as an item removed here since the last sync: localSlots). This
  // page's own ones only when the key holds another value: one whose key is gone stays for the merge
  // or the write (a deletion of this page's own, see vault.cleared). Returns the number dropped.
  function settleFpTombs() {
    const done = [];
    for (const k of vault.prune) {
      if ((vault.tombFp.has(k) || (vault.own.has(k) && vault.known.has(k))) && tombVerdict(k) === "done") done.push(k);
    }
    for (const k of done) {
      dropTomb(k);
      vault.localSlots.delete(k);
    }
    unstoreTombs(done);
    return done.length;
  }

  function vaultEvent(level, message, extra = {}) {
    try {
      window.dispatchEvent(new CustomEvent("kameleo:vault", { detail: { level, message, ...extra } }));
    } catch {}
  }

  // Snapshot pre-boot localStorage presence BEFORE loadExtras() or app.js writes anything.
  let hadLocalExtras = false;
  let hadLegacyLocalKeys = false;
  try {
    hadLocalExtras = Boolean(localStorage.getItem(LS_EXTRAS_KEY));
    hadLegacyLocalKeys = localStorage.getItem("km_theme") !== null || localStorage.getItem("km_favorites") !== null;
  } catch {}
  let extras = loadExtras();
  // The 刷新代理 IP route as this tab last read it from the stored extras or wrote it there
  // (syncStoredRoute).
  let routeSeen = extras.refreshRoute;
  // Writes this tab's copy of the extras (storageCopy) to localStorage; throws as setItem does.
  function writeExtras() {
    localStorage.setItem(LS_EXTRAS_KEY, JSON.stringify(storageCopy(extras)));
    routeSeen = extras.refreshRoute; // written (see syncStoredRoute)
  }
  vault.marks = loadedMarks || new Set();
  vault.marksKnown = loadedMarks !== null;
  vault.prune = new Set(loadedTombs);
  for (const k of loadedTombs) if (loadedTombFp.has(k)) vault.tombFp.set(k, loadedTombFp.get(k));
  vault.seen = new Set(secretSlots(extras).map((s) => s.key));
  for (const k of vault.seen) dropTomb(k);
  vault.legacy = collectSecrets(extras);
  noteSeenMap(vault.legacy);
  vault.legacyCount = vault.legacy.size;
  if (!vault.legacy.size) vault.legacy = null;
  if (qpSlotMinted) {
    // The new slot id must survive a reload (the vault entry is written under it).
    try { writeExtras(); } catch {}
  }

  // --------------------------------------------------------------------------
  // SQLite non-secret UI state persistence (/api/ui-state, engine v2.3.0+, health.uiState)
  // NEVER reuses storageCopy(): storageCopy keeps unmigrated vault.legacy & qpLegacyText plaintext
  // in localStorage until vault.bin confirms migration. remoteUiStateCopy() unconditionally strips
  // ALL secrets, embedded proxy credentials/[refreshUrl], otpauth:// URIs, recursive denylist keys,
  // vaultEpoch, and local-only vaultTombs / vaultTombsFp without any side effects.
  // --------------------------------------------------------------------------
  const UI_STATE_DENY_KEYS = new Set([
    "password", "passwd", "pwd", "proxypassword",
    "secret", "secret2fa", "totpsecret", "otpsecret",
    "refreshurl", "proxyrefreshurl", "rotationurl",
    "apikey", "apitoken", "accesstoken", "refreshtoken", "bearertoken", "updatetoken",
    "privatekey", "passphrase", "authorization", "authheader",
    "vaultepoch", "vaultdata", "vaulttombsfp",
  ]);
  const UI_STATE_MARK_KINDS = new Set(["acct", "pool", "pmeta", "qp", "snap"]);
  const UI_STATE_MARK_FIELDS = new Set(["password", "secret2fa", "refreshUrl", "proxyPassword", "proxyRefreshUrl"]);
  const UI_STATE_MAX_MARKS = 8192;
  const UI_STATE_MAX_DEPTH = 32;
  const UI_STATE_KEEPALIVE_BYTES = 60000;
  const UI_STATE_DEBOUNCE_MS = 250;
  const UI_STATE_MAX_CONFLICTS = 6;
  const HEX_32_RE = /^[0-9a-f]{32}$/;
  const REFRESH_GROUP_GLOBAL_RE = /\[\s*https?:\/\/[^\]]*\]/gi;
  const REFRESH_GROUP_TEST_RE = /\[\s*https?:\/\/[^\]]*\]/i;
  const SCHEME_PREFIX_RE = /^([a-z][a-z0-9+.-]*):\/\//i;
  const RFC3339_PREFIX_RE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/;
  const OTPAUTH_RE = /otpauth:\/\//i;
  const UI_STATE_ID_ARRAYS = ["accounts", "proxyPool", "bookmarks", "extensions", "savedViews", "liveRecycleCache"];
  const UI_STATE_SETS = ["favorites", "customFolders"];
  const UI_STATE_MAPS = ["windowColors", "tagColors", "proxyMeta", "proxyGeoCache"];
  const UI_STATE_SCALARS = [
    "theme", "density", "sidebarCollapsed", "showNotes", "skipRecycleConfirm",
    "colWidthsV2", "colWidthsV3", "pageSize", "columns", "quickPrefs", "refreshRoute",
  ];

  function normDenyKey(k) {
    return String(k || "").replace(/[_-]/g, "").toLowerCase();
  }

  function isValidPortSeg(seg) {
    if (typeof seg !== "string" || !/^\d{1,5}$/.test(seg)) return false;
    const n = Number(seg);
    return Number.isInteger(n) && n >= 1 && n <= 65535;
  }

  function isPlausibleHostSeg(seg) {
    const t = String(seg || "").trim();
    if (!t) return false;
    if (t.startsWith("[") && t.endsWith("]") && t.length >= 4) return isValidIpv6(t.slice(1, -1));
    if (isValidIpv4(t)) return true;
    if (t.toLowerCase() === "localhost") return true;
    return t.includes(".") && isValidProxyHost(t);
  }

  function authorityPasswordSpan(rest) {
    if (typeof rest !== "string" || !rest) return null;
    // 1. Standard RFC 3986 authority segment before first /, ?, #.
    const cut = rest.search(/[/?#]/);
    const auth = cut >= 0 ? rest.slice(0, cut) : rest;
    const at = auth.lastIndexOf("@");
    if (at >= 0) {
      const uinfo = auth.slice(0, at);
      const col = uinfo.indexOf(":");
      if (col >= 0 && uinfo.slice(col + 1).length > 0) return { at, col };
    }
    // 2. Passwords containing unencoded /, ?, #, or spaces: scan @ right-to-left where suffix begins with host:port or [ipv6]:port.
    for (let i = rest.lastIndexOf("@"); i >= 0; i = rest.lastIndexOf("@", i - 1)) {
      const suffix = rest.slice(i + 1).split(/[\s{[]/, 1)[0];
      if (!suffix || !splitHostPortStrict(suffix).valid) continue;
      const uinfo = rest.slice(0, i);
      const col = uinfo.indexOf(":");
      if (col >= 0 && uinfo.slice(col + 1).length > 0) {
        // Ignore a scheme delimiter like "prefix http://user" (not a user:pass colon).
        if (uinfo.slice(col, col + 3) === "://" && /(?:^|\s)[a-z][a-z0-9+.-]*$/i.test(uinfo.slice(0, col))) {
          const afterScheme = uinfo.slice(col + 3);
          const col2 = afterScheme.indexOf(":");
          if (col2 >= 0 && afterScheme.slice(col2 + 1).length > 0) return { at: i, col: col + 3 + col2 };
          continue;
        }
        return { at: i, col };
      }
    }
    return null;
  }

  function splitColonProxySecret(rest) {
    if (typeof rest !== "string" || !rest) return null;
    if (RFC3339_PREFIX_RE.test(rest) || isValidIpv6(rest)) return null;
    // 1. [ipv6]:port:user:pass
    if (rest.startsWith("[")) {
      const close = rest.indexOf("]");
      if (close > 1 && isValidIpv6(rest.slice(1, close)) && rest[close + 1] === ":") {
        const after = rest.slice(close + 2).split(":");
        if (after.length >= 3 && isValidPortSeg(after[0]) && after.slice(2).join(":").length > 0) {
          return { host: rest.slice(0, close + 1), port: after[0], user: after[1] };
        }
      }
      return null;
    }
    // 2. user:pass:[ipv6]:port
    const lb = rest.lastIndexOf(":[");
    if (lb > 0) {
      const rb = rest.indexOf("]:", lb + 2);
      if (rb > lb + 2 && isValidIpv6(rest.slice(lb + 2, rb))) {
        const portPart = rest.slice(rb + 2).split(/[/?#]/, 1)[0];
        if (isValidPortSeg(portPart)) {
          const up = rest.slice(0, lb);
          const col = up.indexOf(":");
          if (col >= 0 && up.slice(col + 1).length > 0) {
            return { host: rest.slice(lb + 1, rb + 1), port: portPart, user: up.slice(0, col) };
          }
        }
      }
    }
    const segs = rest.split(":");
    if (segs.length < 4) return null;
    // 3. host:port:user:pass (with or without scheme://)
    if (segs[0].length > 0 && isValidPortSeg(segs[1]) && segs.slice(3).join(":").length > 0) {
      return { host: segs[0], port: segs[1], user: segs[2] };
    }
    // 4. user:pass:host:port (including passwords containing colons when tail is plausible host:port)
    const lastPort = segs[segs.length - 1].split(/[/?#]/, 1)[0];
    const prevHost = segs[segs.length - 2];
    if (isValidPortSeg(lastPort) && isPlausibleHostSeg(prevHost)) {
      const passPart = segs.slice(1, segs.length - 2).join(":");
      if (passPart.length > 0) {
        return { host: prevHost, port: lastPort, user: segs[0] };
      }
    }
    return null;
  }

  function proxyHasEmbeddedSecret(raw) {
    const s = String(raw || "").trim();
    if (!s) return false;
    if (REFRESH_GROUP_TEST_RE.test(s)) return true;
    if (OTPAUTH_RE.test(s)) return true;
    const smFull = SCHEME_PREFIX_RE.exec(s);
    const restFull = smFull ? s.slice(smFull[0].length) : s;
    if (authorityPasswordSpan(restFull)) return true;
    const noteCut = s.indexOf("{");
    const core = (noteCut >= 0 ? s.slice(0, noteCut) : s).trim();
    const head = core.split(/\s/, 1)[0];
    const smCore = SCHEME_PREFIX_RE.exec(core);
    const restCore = smCore ? core.slice(smCore[0].length) : core;
    if (authorityPasswordSpan(restCore)) return true;
    const smHead = SCHEME_PREFIX_RE.exec(head);
    const restHead = smHead ? head.slice(smHead[0].length) : head;
    if (authorityPasswordSpan(restHead)) return true;
    if (smHead) {
      try {
        const u = new URL(head);
        if (u.password && u.password.length > 0) return true;
      } catch {}
    }
    if (splitColonProxySecret(restHead)) return true;
    if (restCore !== restHead && splitColonProxySecret(restCore)) return true;
    return false;
  }

  function stripProxySecretForRemote(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (!trimmed) return "";
    let out = splitProxyPassword(trimmed).text;
    out = out.replace(REFRESH_GROUP_GLOBAL_RE, "").replace(/\s{2,}/g, " ").trim();
    if (OTPAUTH_RE.test(out)) return "";
    if (proxyHasEmbeddedSecret(out)) {
      const smFull = SCHEME_PREFIX_RE.exec(out);
      const pfxFull = smFull ? smFull[0] : "";
      const restFull = smFull ? out.slice(pfxFull.length) : out;
      const spanFull = authorityPasswordSpan(restFull);
      if (spanFull) {
        const user = restFull.slice(0, spanFull.col).trim();
        const afterAt = restFull.slice(spanFull.at + 1).trim();
        out = `${pfxFull}${user ? `${user}@` : ""}${afterAt}`.trim();
      } else {
        const noteIdx = out.indexOf("{");
        const core = (noteIdx >= 0 ? out.slice(0, noteIdx) : out).trim();
        const noteTail = noteIdx >= 0 ? ` ${out.slice(noteIdx).trim()}` : "";
        const sm = SCHEME_PREFIX_RE.exec(core);
        const pfx = sm ? sm[0] : "";
        const rest = sm ? core.slice(pfx.length) : core;
        const span = authorityPasswordSpan(rest);
        if (span) {
          const user = rest.slice(0, span.col).trim();
          const hostPart = rest.slice(span.at + 1).trim();
          out = `${pfx}${user ? `${user}@` : ""}${hostPart}${noteTail}`.trim();
        }
      }
    }
    if (proxyHasEmbeddedSecret(out)) {
      const noteIdx = out.indexOf("{");
      const core = (noteIdx >= 0 ? out.slice(0, noteIdx) : out).trim();
      const noteTail = noteIdx >= 0 ? ` ${out.slice(noteIdx).trim()}` : "";
      const sm = SCHEME_PREFIX_RE.exec(core);
      const pfx = sm ? sm[0] : "";
      const rest = sm ? core.slice(pfx.length) : core;
      const colInfo = splitColonProxySecret(rest.split(/\s/, 1)[0]) || splitColonProxySecret(rest);
      if (colInfo) {
        const userPart = colInfo.user ? `${encodeURIComponent(colInfo.user)}@` : "";
        out = `${pfx}${userPart}${colInfo.host}:${colInfo.port}${noteTail}`.trim();
      }
    }
    if (proxyHasEmbeddedSecret(out)) return "";
    return out;
  }

  function isValidVaultMark(k) {
    if (typeof k !== "string" || !k || OTPAUTH_RE.test(k)) return false;
    let parsed = null;
    try { parsed = JSON.parse(k); } catch { return false; }
    if (!Array.isArray(parsed) || parsed.length !== 3) return false;
    const [kind, id, field] = parsed;
    if (typeof kind !== "string" || typeof id !== "string" || typeof field !== "string") return false;
    if (!UI_STATE_MARK_KINDS.has(kind) || !UI_STATE_MARK_FIELDS.has(field)) return false;
    if (!id || id.length > 512) return false;
    if (JSON.stringify([kind, id, field]) !== k) return false;
    if (kind === "qp") {
      const sp = id.indexOf(" ");
      if (sp > 0 && QP_SLOT_RE.test(id.slice(0, sp))) {
        if (proxyHasEmbeddedSecret(id.slice(sp + 1))) return false;
      } else if (proxyHasEmbeddedSecret(id)) {
        return false;
      }
    }
    return true;
  }

  function normalizeMarkForRemote(k) {
    if (isValidVaultMark(k)) return k;
    if (typeof k !== "string" || !k || OTPAUTH_RE.test(k)) return "";
    let parsed = null;
    try { parsed = JSON.parse(k); } catch { return ""; }
    if (!Array.isArray(parsed) || parsed.length !== 3) return "";
    const [kind, id, field] = parsed;
    if (kind !== "qp" || typeof id !== "string" || !UI_STATE_MARK_FIELDS.has(field)) return "";
    const sp = id.indexOf(" ");
    if (sp > 0 && QP_SLOT_RE.test(id.slice(0, sp))) {
      const cleanProxy = stripProxySecretForRemote(id.slice(sp + 1));
      if (!cleanProxy) return "";
      const norm = JSON.stringify(["qp", `${id.slice(0, sp)} ${cleanProxy}`, field]);
      return isValidVaultMark(norm) ? norm : "";
    }
    return "";
  }

  function stripSecretsDeep(node, depth = 0) {
    if (depth > UI_STATE_MAX_DEPTH || node === null || node === undefined) return node;
    if (typeof node === "string") return OTPAUTH_RE.test(node) ? "" : node;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        node[i] = stripSecretsDeep(node[i], depth + 1);
      }
      return node;
    }
    if (typeof node === "object") {
      for (const k of Object.keys(node)) {
        if (UI_STATE_DENY_KEYS.has(normDenyKey(k)) || OTPAUTH_RE.test(k)) {
          delete node[k];
          continue;
        }
        const v = node[k];
        if (typeof v === "string") {
          if (OTPAUTH_RE.test(v)) node[k] = "";
        } else if (v && typeof v === "object") {
          stripSecretsDeep(v, depth + 1);
        }
      }
    }
    return node;
  }

  function collectMarksNonMutating(ex) {
    const out = new Set();
    const pushMark = (k) => {
      const m = normalizeMarkForRemote(k);
      if (m) out.add(m);
    };
    const isLive = ex === extras;
    const holdLiveMark = (k) => isLive && (
      (vault.state !== "ready" && vault.marks.has(k)) ||
      (pendingRemoteMarks.has(k) && !vault.cleared.has(k) && !vault.prune.has(k))
    );
    if (isLive && vault.marks) {
      for (const k of vault.marks) {
        if (vault.state !== "ready" || k === vault.qpLostKey) pushMark(k);
      }
    }
    if (!isLive && Array.isArray(ex?.vaultMarks)) {
      ex.vaultMarks.forEach(pushMark);
    }
    const qp = ex?.quickPrefs;
    if (qp && typeof qp === "object" && typeof qp.proxy === "string" && qp.proxy.trim() && QP_SLOT_RE.test(String(qp.pwSlot || ""))) {
      const cleanProxy = stripProxySecretForRemote(qp.proxy);
      if (cleanProxy) {
        const sp = splitProxyPassword(qp.proxy);
        const pwKey = JSON.stringify(["qp", `${qp.pwSlot} ${cleanProxy}`, "proxyPassword"]);
        const rfKey = JSON.stringify(["qp", `${qp.pwSlot} ${cleanProxy}`, "proxyRefreshUrl"]);
        if ((typeof qp.proxyPassword === "string" && qp.proxyPassword) || sp.password || holdLiveMark(pwKey) || (isLive && vault.qpLostKey === pwKey)) {
          pushMark(pwKey);
        }
        if ((typeof qp.proxyRefreshUrl === "string" && qp.proxyRefreshUrl) || sp.refreshUrl || holdLiveMark(rfKey)) {
          pushMark(rfKey);
        }
      }
    }
    if (Array.isArray(ex?.accounts)) {
      for (const a of ex.accounts) {
        if (!a || typeof a !== "object" || typeof a.id !== "string" || !a.id) continue;
        for (const f of ["password", "secret2fa"]) {
          const k = JSON.stringify(["acct", a.id, f]);
          if ((typeof a[f] === "string" && a[f]) || holdLiveMark(k)) pushMark(k);
        }
      }
    }
    if (Array.isArray(ex?.proxyPool)) {
      for (const p of ex.proxyPool) {
        if (!p || typeof p !== "object" || typeof p.id !== "string" || !p.id) continue;
        for (const f of ["password", "refreshUrl"]) {
          const k = JSON.stringify(["pool", p.id, f]);
          if ((typeof p[f] === "string" && p[f]) || holdLiveMark(k)) pushMark(k);
        }
      }
    }
    const pm = ex?.proxyMeta;
    if (pm && typeof pm === "object" && !Array.isArray(pm)) {
      for (const id of Object.keys(pm)) {
        const m = pm[id];
        if (!m || typeof m !== "object" || Array.isArray(m) || !id) continue;
        const k = JSON.stringify(["pmeta", id, "refreshUrl"]);
        if ((typeof m.refreshUrl === "string" && m.refreshUrl) || holdLiveMark(k)) pushMark(k);
      }
    }
    if (Array.isArray(ex?.liveRecycleCache)) {
      for (const s of ex.liveRecycleCache) {
        if (!s || typeof s !== "object" || typeof s.id !== "string" || !s.id || !s.proxy || typeof s.proxy !== "object") continue;
        const k = JSON.stringify(["snap", s.id, "password"]);
        if ((typeof s.proxy.password === "string" && s.proxy.password) || holdLiveMark(k)) pushMark(k);
      }
    }
    return Array.from(out).sort().slice(0, UI_STATE_MAX_MARKS);
  }

  // Strictly side-effect-free remote copy for PUT /api/ui-state.
  // Ignores vault.legacy and qpLegacyText; never mutates ex, vault, or localStorage.
  function remoteUiStateCopy(ex) {
    if (!ex || typeof ex !== "object" || Array.isArray(ex)) return {};
    const copy = JSON.parse(JSON.stringify(ex));
    delete copy.vaultMarks;
    delete copy.vaultTombs;
    delete copy.vaultTombsFp;
    delete copy.vaultEpoch;
    delete copy.vaultData;

    // 1. Unconditionally delete every secret slot (ignoring vault.legacy completely).
    for (const s of secretSlots(copy)) {
      if (hasOwn(s.obj, s.field)) delete s.obj[s.field];
    }

    // 2. Unconditionally scrub known containers (including malformed items without id).
    if (copy.quickPrefs && typeof copy.quickPrefs === "object" && !Array.isArray(copy.quickPrefs)) {
      delete copy.quickPrefs.proxyPassword;
      delete copy.quickPrefs.proxyRefreshUrl;
      if (typeof copy.quickPrefs.proxy === "string") {
        copy.quickPrefs.proxy = stripProxySecretForRemote(copy.quickPrefs.proxy);
      } else {
        copy.quickPrefs.proxy = "";
      }
      if (hasOwn(copy.quickPrefs, "pwSlot") && !QP_SLOT_RE.test(String(copy.quickPrefs.pwSlot || ""))) {
        delete copy.quickPrefs.pwSlot;
      }
    }
    if (Array.isArray(copy.accounts)) {
      for (const a of copy.accounts) {
        if (!a || typeof a !== "object") continue;
        delete a.password;
        delete a.secret2fa;
      }
    }
    if (Array.isArray(copy.proxyPool)) {
      for (const p of copy.proxyPool) {
        if (!p || typeof p !== "object") continue;
        delete p.password;
        delete p.refreshUrl;
        for (const pf of ["raw", "url", "endpoint", "proxy", "host"]) {
          if (typeof p[pf] === "string" && proxyHasEmbeddedSecret(p[pf])) p[pf] = stripProxySecretForRemote(p[pf]);
        }
      }
    }
    if (copy.proxyMeta && typeof copy.proxyMeta === "object" && !Array.isArray(copy.proxyMeta)) {
      for (const k of Object.keys(copy.proxyMeta)) {
        const m = copy.proxyMeta[k];
        if (typeof m === "string") {
          copy.proxyMeta[k] = proxyHasEmbeddedSecret(m) ? stripProxySecretForRemote(m) : m;
          continue;
        }
        if (!m || typeof m !== "object" || Array.isArray(m)) continue;
        delete m.refreshUrl;
        for (const mk of Object.keys(m)) {
          if (typeof m[mk] === "string" && proxyHasEmbeddedSecret(m[mk])) {
            m[mk] = stripProxySecretForRemote(m[mk]);
          }
        }
      }
    }
    if (Array.isArray(copy.liveRecycleCache)) {
      for (const s of copy.liveRecycleCache) {
        if (!s || typeof s !== "object") continue;
        if (typeof s.proxy === "string") {
          s.proxy = proxyHasEmbeddedSecret(s.proxy) ? stripProxySecretForRemote(s.proxy) : s.proxy;
          continue;
        }
        if (!s.proxy || typeof s.proxy !== "object" || Array.isArray(s.proxy)) continue;
        delete s.proxy.password;
        delete s.proxy.refreshUrl;
        for (const pf of ["raw", "url", "endpoint", "proxy", "host"]) {
          if (typeof s.proxy[pf] === "string" && proxyHasEmbeddedSecret(s.proxy[pf])) {
            s.proxy[pf] = stripProxySecretForRemote(s.proxy[pf]);
          }
        }
      }
    }
    if (copy.sync && typeof copy.sync === "object" && !Array.isArray(copy.sync)) {
      copy.sync.active = false;
    } else {
      copy.sync = { active: false, masterId: "", selectedIds: [], arrange: { ...DEFAULT_SYNC_ARRANGE }, options: { ...DEFAULT_SYNC_OPTIONS } };
    }

    // 3. Recursive normalized key denylist + otpauth:// sweep at every object depth.
    stripSecretsDeep(copy, 0);

    // 4. Validated 3-tuple vaultMarks (key names only, zero secret values).
    const marks = collectMarksNonMutating(ex);
    if (ex === extras) {
      if (vault.marksKnown || marks.length) copy.vaultMarks = marks;
    } else if (Array.isArray(ex.vaultMarks) || marks.length) {
      copy.vaultMarks = marks;
    }
    return copy;
  }

  function stableJson(val) {
    if (val === null || typeof val !== "object") return JSON.stringify(val);
    if (Array.isArray(val)) return `[${val.map((x) => (x === undefined ? "null" : stableJson(x))).join(",")}]`;
    const keys = Object.keys(val).filter((k) => val[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(val[k])}`).join(",")}}`;
  }

  function defaultCompareSig(remote) {
    const c = JSON.parse(JSON.stringify(remote || {}));
    if (c.quickPrefs && typeof c.quickPrefs === "object") delete c.quickPrefs.pwSlot;
    if (Array.isArray(c.vaultMarks) && c.vaultMarks.length === 0) delete c.vaultMarks;
    return stableJson(c);
  }

  const bootRemoteCopy = remoteUiStateCopy(extras);
  const defaultUiCompareSig = (() => {
    const prevLegacy = qpLegacyText;
    try {
      const def = buildDefaultExtras();
      def.theme = "light";
      def.favorites = [];
      return defaultCompareSig(remoteUiStateCopy(def));
    } finally {
      qpLegacyText = prevLegacy;
    }
  })();

  const uiState = {
    state: "idle", // idle | loading | ready | unavailable | error
    version: 0,
    epoch: null,
    rev: null,
    updatedAt: null,
    baseData: null,
    syncedSig: "",
    busy: false,
    pending: false,
    timer: 0,
    conflicts: 0,
    conflictTimer: 0,
    loadPromise: null,
    pullPromise: null,
    lastErr: "",
    wentBackWarned: false,
  };

  function uiStateEvent(level, changed = false, message = "") {
    try {
      window.dispatchEvent(new CustomEvent("kameleo:ui-state", {
        detail: {
          level,
          changed: Boolean(changed),
          message,
          version: uiState.version,
          epoch: uiState.epoch,
          rev: uiState.rev,
          state: uiState.state,
        },
      }));
    } catch {}
  }

  function readUiStateMeta() {
    try {
      const raw = localStorage.getItem(LS_UISTATE_META_KEY);
      if (!raw) return null;
      const m = JSON.parse(raw);
      if (!m || typeof m !== "object" || Array.isArray(m)) return null;
      const version = Number(m.version);
      if (!Number.isInteger(version) || version < 0) return null;
      const epoch = typeof m.epoch === "string" && m.epoch ? m.epoch : null;
      const rev = typeof m.rev === "string" && HEX_32_RE.test(m.rev) ? m.rev : null;
      return { epoch, version, rev };
    } catch {
      return null;
    }
  }

  function writeUiStateMeta(epoch, version, rev) {
    try {
      localStorage.setItem(LS_UISTATE_META_KEY, JSON.stringify({
        epoch: typeof epoch === "string" && epoch ? epoch : null,
        version: Number.isInteger(Number(version)) ? Number(version) : 0,
        rev: typeof rev === "string" && HEX_32_RE.test(rev) ? rev : null,
      }));
    } catch {}
  }

  function sanitizeExtrasIsolated(raw) {
    const prevLegacy = qpLegacyText;
    try {
      return sanitizeExtras(raw);
    } finally {
      qpLegacyText = prevLegacy;
    }
  }

  function normalizeServerUiState(srvData, fallbackPwSlot = "") {
    const src = srvData && typeof srvData === "object" && !Array.isArray(srvData) ? deepClone(srvData) : {};
    const rawMarks = Array.isArray(src.vaultMarks) ? src.vaultMarks.map(normalizeMarkForRemote).filter(Boolean) : null;
    const srvSlot = src.quickPrefs && typeof src.quickPrefs === "object" && QP_SLOT_RE.test(String(src.quickPrefs.pwSlot || ""))
      ? src.quickPrefs.pwSlot
      : "";
    const san = sanitizeExtrasIsolated(src);
    if (!srvSlot && QP_SLOT_RE.test(String(fallbackPwSlot || ""))) {
      san.quickPrefs.pwSlot = fallbackPwSlot;
    }
    const clean = remoteUiStateCopy(san);
    clean.vaultMarks = rawMarks ? Array.from(new Set(rawMarks)).sort().slice(0, UI_STATE_MAX_MARKS) : [];
    clean.sync.active = false;
    return clean;
  }

  function mergeIdArrayUnion(localArr, serverArr, preferLocal) {
    const l = Array.isArray(localArr) ? localArr : [];
    const s = Array.isArray(serverArr) ? serverArr : [];
    const primary = preferLocal ? l : s;
    const secondary = preferLocal ? s : l;
    const out = [];
    const seen = new Set();
    for (const it of primary) {
      if (!it || typeof it !== "object") continue;
      const id = typeof it.id === "string" && it.id ? it.id : "";
      if (id) {
        if (seen.has(id)) continue;
        seen.add(id);
      }
      out.push(deepClone(it));
    }
    for (const it of secondary) {
      if (!it || typeof it !== "object") continue;
      const id = typeof it.id === "string" && it.id ? it.id : "";
      if (id && seen.has(id)) continue;
      if (id) seen.add(id);
      out.push(deepClone(it));
    }
    return out;
  }

  function mergeIdArrayThreeWay(baseArr, localArr, serverArr) {
    const toMap = (arr) => {
      const m = new Map();
      const order = [];
      for (const it of (Array.isArray(arr) ? arr : [])) {
        if (!it || typeof it !== "object" || typeof it.id !== "string" || !it.id) continue;
        if (!m.has(it.id)) order.push(it.id);
        m.set(it.id, it);
      }
      return { m, order };
    };
    const b = toMap(baseArr);
    const l = toMap(localArr);
    const s = toMap(serverArr);
    const out = [];
    const emitted = new Set();
    for (const id of s.order) {
      const si = s.m.get(id);
      const bi = b.m.get(id);
      const li = l.m.get(id);
      if (li) {
        const pick = bi && stableJson(li) === stableJson(bi) ? si : li;
        out.push(deepClone(pick));
        emitted.add(id);
      } else if (!bi) {
        out.push(deepClone(si));
        emitted.add(id);
      } else if (stableJson(si) !== stableJson(bi)) {
        out.push(deepClone(si));
        emitted.add(id);
      }
      // else: removed locally & unchanged on server -> drop
    }
    for (const id of l.order) {
      if (emitted.has(id)) continue;
      const li = l.m.get(id);
      const bi = b.m.get(id);
      if (!bi || stableJson(li) !== stableJson(bi)) {
        out.push(deepClone(li));
        emitted.add(id);
      }
      // else: deleted on server & unchanged locally -> drop
    }
    return out;
  }

  function mergeMapUnion(localMap, serverMap, preferLocal) {
    const out = Object.create(null);
    const l = localMap && typeof localMap === "object" && !Array.isArray(localMap) ? localMap : {};
    const s = serverMap && typeof serverMap === "object" && !Array.isArray(serverMap) ? serverMap : {};
    const first = preferLocal ? s : l;
    const second = preferLocal ? l : s;
    for (const k of Object.keys(first)) safeSetProp(out, k, deepClone(first[k]));
    for (const k of Object.keys(second)) safeSetProp(out, k, deepClone(second[k]));
    return out;
  }

  function mergeMapThreeWay(baseMap, localMap, serverMap) {
    const b = baseMap && typeof baseMap === "object" && !Array.isArray(baseMap) ? baseMap : {};
    const l = localMap && typeof localMap === "object" && !Array.isArray(localMap) ? localMap : {};
    const s = serverMap && typeof serverMap === "object" && !Array.isArray(serverMap) ? serverMap : {};
    const out = Object.create(null);
    const keys = new Set([...Object.keys(s), ...Object.keys(l)]);
    for (const k of keys) {
      const inB = hasOwn(b, k);
      const inL = hasOwn(l, k);
      const inS = hasOwn(s, k);
      if (inL && inS) {
        safeSetProp(out, k, deepClone(inB && stableJson(l[k]) === stableJson(b[k]) ? s[k] : l[k]));
      } else if (inL) {
        if (!inB || stableJson(l[k]) !== stableJson(b[k])) safeSetProp(out, k, deepClone(l[k]));
      } else if (inS) {
        if (!inB || stableJson(s[k]) !== stableJson(b[k])) safeSetProp(out, k, deepClone(s[k]));
      }
    }
    return out;
  }

  function mergeSetUnion(localArr, serverArr, lower = false) {
    const norm = (x) => (typeof x === "string" ? (lower ? normId(x) : x.trim()) : "");
    const out = [];
    const seen = new Set();
    for (const arr of [serverArr, localArr]) {
      for (const raw of (Array.isArray(arr) ? arr : [])) {
        const v = norm(raw);
        if (!v || seen.has(v)) continue;
        seen.add(v);
        out.push(v);
      }
    }
    return out;
  }

  function mergeSetThreeWay(baseArr, localArr, serverArr, lower = false) {
    const norm = (x) => (typeof x === "string" ? (lower ? normId(x) : x.trim()) : "");
    const toSet = (arr) => new Set((Array.isArray(arr) ? arr : []).map(norm).filter(Boolean));
    const b = toSet(baseArr);
    const l = toSet(localArr);
    const s = toSet(serverArr);
    const out = [];
    const seen = new Set();
    const add = (v) => { if (v && !seen.has(v)) { seen.add(v); out.push(v); } };
    for (const v of s) {
      if (!(b.has(v) && !l.has(v))) add(v);
    }
    for (const v of l) {
      if (!b.has(v)) add(v);
    }
    return out;
  }

  function mergeSyncThreeWay(baseSync, localSync, serverSync) {
    const b = baseSync && typeof baseSync === "object" ? baseSync : {};
    const l = localSync && typeof localSync === "object" ? localSync : {};
    const s = serverSync && typeof serverSync === "object" ? serverSync : {};
    const pick = (k, fb) => (stableJson(l[k]) !== stableJson(b[k]) ? deepClone(l[k] !== undefined ? l[k] : fb) : deepClone(s[k] !== undefined ? s[k] : (l[k] !== undefined ? l[k] : fb)));
    return {
      active: false,
      masterId: normId(pick("masterId", "")),
      selectedIds: mergeSetThreeWay(b.selectedIds, l.selectedIds, s.selectedIds, true),
      arrange: sanitizeSyncArrange(pick("arrange", DEFAULT_SYNC_ARRANGE)),
      options: sanitizeSyncOptions(pick("options", DEFAULT_SYNC_OPTIONS)),
    };
  }

  function unionMergeUiState(local, server, { preferLocal = false } = {}) {
    const l = local && typeof local === "object" ? local : {};
    const s = server && typeof server === "object" ? server : {};
    const out = {};
    for (const k of UI_STATE_SCALARS) {
      if (k === "quickPrefs" && !preferLocal) {
        const sProxy = String(s.quickPrefs?.proxy || "").trim();
        const lProxy = String(l.quickPrefs?.proxy || "").trim();
        out.quickPrefs = deepClone(!sProxy && lProxy ? l.quickPrefs : (s.quickPrefs !== undefined ? s.quickPrefs : l.quickPrefs));
      } else if (preferLocal) {
        out[k] = deepClone(l[k] !== undefined ? l[k] : s[k]);
      } else {
        out[k] = deepClone(s[k] !== undefined ? s[k] : l[k]);
      }
    }
    for (const k of UI_STATE_ID_ARRAYS) out[k] = mergeIdArrayUnion(l[k], s[k], preferLocal);
    for (const k of UI_STATE_SETS) out[k] = mergeSetUnion(l[k], s[k], k === "favorites");
    for (const k of UI_STATE_MAPS) out[k] = mergeMapUnion(l[k], s[k], preferLocal);
    const baseSync = preferLocal ? (l.sync || s.sync) : (s.sync || l.sync);
    out.sync = {
      active: false,
      masterId: normId(baseSync?.masterId || (preferLocal ? s.sync?.masterId : l.sync?.masterId) || ""),
      selectedIds: mergeSetUnion(l.sync?.selectedIds, s.sync?.selectedIds, true),
      arrange: sanitizeSyncArrange(baseSync?.arrange),
      options: sanitizeSyncOptions(baseSync?.options),
    };
    const mergedMarks = mergeSetUnion(l.vaultMarks, s.vaultMarks, false).map(normalizeMarkForRemote).filter(Boolean);
    out.vaultMarks = Array.from(new Set(mergedMarks)).sort().slice(0, UI_STATE_MAX_MARKS);
    return out;
  }

  function threeWayMergeUiState(base, local, server) {
    if (!base || typeof base !== "object") return unionMergeUiState(local, server, { preferLocal: true });
    const l = local && typeof local === "object" ? local : {};
    const s = server && typeof server === "object" ? server : {};
    const out = {};
    for (const k of UI_STATE_SCALARS) {
      if (stableJson(l[k]) !== stableJson(base[k])) {
        out[k] = deepClone(l[k]);
      } else {
        out[k] = deepClone(s[k] !== undefined ? s[k] : l[k]);
      }
    }
    for (const k of UI_STATE_ID_ARRAYS) out[k] = mergeIdArrayThreeWay(base[k], l[k], s[k]);
    for (const k of UI_STATE_SETS) out[k] = mergeSetThreeWay(base[k], l[k], s[k], k === "favorites");
    for (const k of UI_STATE_MAPS) out[k] = mergeMapThreeWay(base[k], l[k], s[k]);
    out.sync = mergeSyncThreeWay(base.sync, l.sync, s.sync);
    const marks = mergeSetThreeWay(base.vaultMarks, l.vaultMarks, s.vaultMarks, false).map(normalizeMarkForRemote).filter(Boolean);
    out.vaultMarks = Array.from(new Set(marks)).sort().slice(0, UI_STATE_MAX_MARKS);
    return out;
  }

  // Applies a merged non-secret snapshot into in-memory `extras` WITHOUT wiping in-memory secrets,
  // WITHOUT minting vault tombstones or resurrecting remotely deleted proxyMeta entries, and
  // preserving incoming server vaultMarks for empty slots until a vault refresh settles (preventing
  // cross-browser vaultMarks ping-pong writes).
  function applyMergedUiState(mergedRemote, { rawServerMarks = null } = {}) {
    const prevSlots = new Set(secretSlots(extras).map((s) => s.key));
    const memSecrets = collectSecrets(extras);
    const prevSig = stableJson(remoteUiStateCopy(extras));

    const nextExtras = sanitizeExtrasIsolated(deepClone(mergedRemote));
    nextExtras.sync.active = false;
    const nextSlots = new Set(secretSlots(nextExtras).map((s) => s.key));

    // Items removed by a remote ui_state merge MUST NOT mint local vault.own tombstones or be
    // resurrected from a stale local vault.known before /api/vault catches up.
    const removedSlots = new Set();
    for (const k of prevSlots) {
      if (!nextSlots.has(k)) {
        removedSlots.add(k);
        dropTomb(k);
        vault.seen.delete(k);
        vault.localSlots.delete(k);
        pendingRemoteMarks.delete(k);
        remotelyRemovedSlots.set(k, vault.known.get(k));
      }
    }
    for (const k of nextSlots) remotelyRemovedSlots.delete(k);

    extras = nextExtras;
    const rawServerMarkSet = Array.isArray(rawServerMarks)
      ? new Set(rawServerMarks.map(normalizeMarkForRemote).filter(Boolean))
      : null;
    if (rawServerMarkSet) {
      for (const norm of rawServerMarkSet) vault.marks.add(norm);
      vault.marksKnown = true;
    }
    const mergedMarkList = Array.isArray(mergedRemote?.vaultMarks)
      ? mergedRemote.vaultMarks.map(normalizeMarkForRemote).filter(Boolean)
      : [];
    for (const norm of mergedMarkList) vault.marks.add(norm);

    // Preserve in-memory plaintext secrets first, then restore known vault secrets (skipping removedSlots).
    applySecrets(extras, memSecrets);
    applySecrets(extras, vault.known, (k) => vault.cleared.has(k));
    adoptWindowRefreshUrls(extras, removedSlots);
    const afterSlots = new Set(secretSlots(extras).map((s) => s.key));
    const afterSecrets = collectSecrets(extras);
    vault.seen = afterSlots;

    // Reconcile pendingRemoteMarks so an already-ready browser doesn't wipe another browser's new
    // vaultMarks (breaking secretPending() and causing an infinite 5s ui_state write loop).
    for (const k of Array.from(pendingRemoteMarks)) {
      if (!afterSlots.has(k) || afterSecrets.has(k) || vault.cleared.has(k) || vault.prune.has(k) || (rawServerMarkSet !== null && !rawServerMarkSet.has(k))) {
        pendingRemoteMarks.delete(k);
      }
    }
    let unseenMarks = false;
    const incomingMarks = rawServerMarkSet ? [...rawServerMarkSet, ...mergedMarkList] : mergedMarkList;
    for (const norm of incomingMarks) {
      if (afterSlots.has(norm) && !afterSecrets.has(norm) && !vault.cleared.has(norm) && !vault.prune.has(norm)) {
        if (!pendingRemoteMarks.has(norm)) unseenMarks = true;
        pendingRemoteMarks.add(norm);
      }
    }

    try {
      writeExtras();
      localStorage.setItem("km_theme", extras.theme || "light");
      localStorage.setItem("km_favorites", JSON.stringify(extras.favorites || []));
    } catch {}

    // Non-blocking vault refresh when unseen server marks arrive on an already-ready page.
    if (unseenMarks && vault.state === "ready" && !vault.busy && !vault.loadPromise) {
      Promise.resolve().then(() => {
        if (vault.state === "ready" && !vault.busy && !vault.loadPromise && pendingRemoteMarks.size > 0) {
          initVault().catch(() => {});
        }
      });
    }
    return stableJson(remoteUiStateCopy(extras)) !== prevSig;
  }

  function resetUiStateForDowngrade() {
    if (uiState.timer) { clearTimeout(uiState.timer); uiState.timer = 0; }
    if (uiState.conflictTimer) { clearTimeout(uiState.conflictTimer); uiState.conflictTimer = 0; }
    pendingRemoteMarks.clear();
    remotelyRemovedSlots.clear();
    uiState.state = "idle";
    uiState.busy = false;
    uiState.pending = false;
    uiState.conflicts = 0;
  }

  function scheduleUiStateSync(delayMs = UI_STATE_DEBOUNCE_MS) {
    if (!engineCap("uiState")) return;
    if (uiState.state === "unavailable") return;
    if (uiState.state !== "ready") {
      uiState.pending = true;
      return;
    }
    if (uiState.timer) clearTimeout(uiState.timer);
    uiState.timer = setTimeout(() => {
      uiState.timer = 0;
      pushUiState().catch(() => {});
    }, Math.max(0, Number(delayMs) || 0));
  }

  function utf8ByteLen(str) {
    try {
      if (typeof TextEncoder === "function") return new TextEncoder().encode(str).length;
    } catch {}
    return str.length * 3;
  }

  async function pushUiState({ initial = false } = {}) {
    if (!engineCap("uiState") || uiState.state !== "ready") return false;
    if (uiState.busy) {
      uiState.pending = true;
      return false;
    }
    if (uiState.timer) { clearTimeout(uiState.timer); uiState.timer = 0; }
    if (uiState.conflictTimer) { clearTimeout(uiState.conflictTimer); uiState.conflictTimer = 0; }

    uiState.busy = true;
    try {
      // Loop handles 1 immediate conflict retry cleanly (subsequent retries use exponential backoff).
      for (let attempt = 0; attempt < 2; attempt++) {
        uiState.pending = false;
        const payload = remoteUiStateCopy(extras);
        const sig = stableJson(payload);
        if (!initial && sig === uiState.syncedSig) return true;

        const baseVersion = uiState.version;
        const baseRev = baseVersion === 0 ? null : uiState.rev;
        try {
          const res = await apiFetch("/api/ui-state", {
            method: "PUT",
            json: { baseVersion, baseRev, data: payload },
          });
          uiState.version = Number(res?.version) || (baseVersion + 1);
          uiState.epoch = typeof res?.epoch === "string" && res.epoch ? res.epoch : uiState.epoch;
          uiState.rev = typeof res?.rev === "string" && HEX_32_RE.test(res.rev) ? res.rev : null;
          uiState.updatedAt = typeof res?.updatedAt === "string" ? res.updatedAt : null;
          uiState.baseData = deepClone(payload);
          uiState.syncedSig = sig;
          uiState.conflicts = 0;
          uiState.lastErr = "";
          writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
          return true;
        } catch (e) {
          if (e?.status === 409) {
            const srv = await apiFetch("/api/ui-state");
            const srvVer = Number(srv?.version) || 0;
            const srvEpoch = typeof srv?.epoch === "string" && srv.epoch ? srv.epoch : null;
            const srvRev = typeof srv?.rev === "string" && HEX_32_RE.test(srv.rev) ? srv.rev : null;
            const curLocal = remoteUiStateCopy(extras);
            const wentBack = Boolean(
              (uiState.epoch && srvEpoch && uiState.epoch !== srvEpoch) ||
              (uiState.version > 0 && srvVer < uiState.version)
            );
            let changed = false;
            if (srvVer === 0) {
              uiState.version = 0;
              uiState.epoch = null;
              uiState.rev = null;
              uiState.updatedAt = null;
              uiState.baseData = {};
              uiState.syncedSig = "";
              writeUiStateMeta(null, 0, null);
            } else {
              const srvNorm = normalizeServerUiState(srv?.data, curLocal.quickPrefs?.pwSlot);
              let merged;
              if (wentBack) {
                merged = unionMergeUiState(curLocal, srvNorm, { preferLocal: true });
              } else if (baseVersion === 0 && srvVer > 0) {
                merged = unionMergeUiState(curLocal, srvNorm, { preferLocal: hadLocalExtras });
              } else {
                merged = threeWayMergeUiState(uiState.baseData, curLocal, srvNorm);
              }
              changed = applyMergedUiState(merged, { rawServerMarks: srv?.data?.vaultMarks });
              uiState.version = srvVer;
              uiState.epoch = srvEpoch;
              uiState.rev = srvRev;
              uiState.updatedAt = typeof srv?.updatedAt === "string" ? srv.updatedAt : null;
              uiState.baseData = deepClone(srvNorm);
              uiState.syncedSig = stableJson(srvNorm);
              writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
            }
            if (wentBack && !uiState.wentBackWarned) {
              uiState.wentBackWarned = true;
              uiStateEvent("warn", changed, "检测到本地工作区数据库已重置或回退到旧版本，已自动保留并合并当前页面的非敏感配置");
            } else if (changed) {
              uiStateEvent("changed", true);
            }
            initial = false;
            const afterSig = stableJson(remoteUiStateCopy(extras));
            if (afterSig === uiState.syncedSig) {
              uiState.conflicts = 0;
              return true;
            }
            uiState.conflicts++;
            if (uiState.conflicts === 1 && attempt === 0) {
              continue; // immediate first retry
            }
            if (uiState.conflicts <= UI_STATE_MAX_CONFLICTS) {
              const backoff = Math.min(8000, 150 * Math.pow(2, Math.max(0, uiState.conflicts - 2)));
              uiState.conflictTimer = setTimeout(() => {
                uiState.conflictTimer = 0;
                pushUiState().catch(() => {});
              }, backoff);
            } else {
              uiState.lastErr = "ui_state_conflict_limit";
              uiStateEvent("err", false, "工作区配置同步冲突次数过多，将在下次修改时重试");
            }
            return false;
          }
          if (e?.status === 404 || e?.status === 405) {
            uiState.state = "unavailable";
            return false;
          }
          if (e?.status === 400 && e?.data?.code === "ui_state_secret_rejected") {
            uiState.lastErr = "ui_state_secret_rejected";
            uiStateEvent("err", false, "同步已拦截敏感字段（密码/密钥仅保存在加密存储中）");
            return false;
          }
          if (e?.status === 413) {
            uiState.lastErr = "ui_state_too_large";
            uiStateEvent("warn", false, "工作区非敏感配置超过 4 MiB 同步上限，仅保存在当前浏览器");
            return false;
          }
          uiState.lastErr = String(e?.data?.code || e?.message || "sync_error");
          return false;
        }
      }
      return false;
    } finally {
      uiState.busy = false;
      if (uiState.pending && uiState.state === "ready" && !uiState.conflictTimer) {
        uiState.pending = false;
        scheduleUiStateSync(UI_STATE_DEBOUNCE_MS);
      }
    }
  }

  async function pullUiStateUpdate() {
    if (!engineCap("uiState") || uiState.state !== "ready" || uiState.busy) return false;
    if (uiState.pullPromise) return uiState.pullPromise;
    uiState.pullPromise = (async () => {
      try {
        const srv = await apiFetch("/api/ui-state");
        if (!srv || typeof srv !== "object" || Array.isArray(srv)) return false;
        const srvVer = Number(srv.version) || 0;
        const srvEpoch = typeof srv.epoch === "string" && srv.epoch ? srv.epoch : null;
        const srvRev = typeof srv.rev === "string" && HEX_32_RE.test(srv.rev) ? srv.rev : null;
        if (srvVer === uiState.version && srvRev === uiState.rev && srvEpoch === uiState.epoch) return false;
        const curLocal = remoteUiStateCopy(extras);
        const wentBack = Boolean(
          (uiState.epoch && srvEpoch && uiState.epoch !== srvEpoch) ||
          (uiState.version > 0 && srvVer < uiState.version)
        );
        if (srvVer === 0) {
          if (wentBack) {
            uiState.version = 0;
            uiState.epoch = null;
            uiState.rev = null;
            uiState.updatedAt = null;
            uiState.baseData = {};
            uiState.syncedSig = "";
            writeUiStateMeta(null, 0, null);
            if (!uiState.wentBackWarned) {
              uiState.wentBackWarned = true;
              uiStateEvent("warn", false, "检测到本地工作区数据库已重置，已自动保留并重新同步当前页面的非敏感配置");
            }
            scheduleUiStateSync(0);
          }
          return false;
        }
        const srvNorm = normalizeServerUiState(srv.data, curLocal.quickPrefs?.pwSlot);
        const merged = wentBack
          ? unionMergeUiState(curLocal, srvNorm, { preferLocal: true })
          : threeWayMergeUiState(uiState.baseData, curLocal, srvNorm);
        const changed = applyMergedUiState(merged, { rawServerMarks: srv.data?.vaultMarks });
        uiState.version = srvVer;
        uiState.epoch = srvEpoch;
        uiState.rev = srvRev;
        uiState.updatedAt = typeof srv.updatedAt === "string" ? srv.updatedAt : null;
        uiState.baseData = deepClone(srvNorm);
        uiState.syncedSig = stableJson(srvNorm);
        writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
        if (wentBack && !uiState.wentBackWarned) {
          uiState.wentBackWarned = true;
          uiStateEvent("warn", changed, "检测到本地工作区数据库已重置或回退到旧版本，已自动保留并合并当前页面的非敏感配置");
        } else if (changed) {
          uiStateEvent("changed", true);
        }
        if (stableJson(remoteUiStateCopy(extras)) !== uiState.syncedSig) {
          scheduleUiStateSync(wentBack ? 0 : UI_STATE_DEBOUNCE_MS);
        }
        return changed;
      } catch {
        return false;
      } finally {
        uiState.pullPromise = null;
      }
    })();
    return uiState.pullPromise;
  }

  function initUiState() {
    if (!engineCap("uiState")) return Promise.resolve(uiState.state);
    if (uiState.loadPromise) return uiState.loadPromise;
    uiState.state = "loading";
    uiState.loadPromise = (async () => {
      let res;
      try {
        res = await apiFetch("/api/ui-state");
      } catch (e) {
        if (e?.status === 404 || e?.status === 405) {
          uiState.state = "unavailable";
        } else {
          uiState.state = "error";
          uiState.lastErr = String(e?.data?.code || e?.message || "load_error");
        }
        return uiState.state;
      }
      if (!res || typeof res !== "object" || Array.isArray(res)) {
        uiState.state = "error";
        uiState.lastErr = "invalid_response";
        return uiState.state;
      }
      const srvVer = Number(res.version) || 0;
      const srvEpoch = typeof res.epoch === "string" && res.epoch ? res.epoch : null;
      const srvRev = typeof res.rev === "string" && HEX_32_RE.test(res.rev) ? res.rev : null;
      const curLocal = remoteUiStateCopy(extras);
      const meta = readUiStateMeta();

      if (srvVer === 0) {
        // Case A: Server empty
        const editedSinceBoot = stableJson(curLocal) !== stableJson(bootRemoteCopy);
        const nonDefault = defaultCompareSig(curLocal) !== defaultUiCompareSig;
        const dbWasReset = Boolean(meta && meta.version > 0);
        if (hadLocalExtras || hadLegacyLocalKeys || editedSinceBoot || nonDefault || dbWasReset) {
          uiState.version = 0;
          uiState.epoch = null;
          uiState.rev = null;
          uiState.updatedAt = null;
          uiState.baseData = {};
          uiState.syncedSig = "";
          uiState.state = "ready";
          await pushUiState({ initial: true });
          if (dbWasReset && !uiState.wentBackWarned) {
            uiState.wentBackWarned = true;
            uiStateEvent("warn", false, "检测到本地工作区数据库已重置，已自动恢复并同步当前页面的非敏感配置");
          } else {
            uiStateEvent("ready", false);
          }
        } else {
          // Completely fresh install: stay at version 0 without an unnecessary DB write.
          uiState.version = 0;
          uiState.epoch = null;
          uiState.rev = null;
          uiState.updatedAt = null;
          uiState.baseData = deepClone(curLocal);
          uiState.syncedSig = stableJson(curLocal);
          uiState.state = "ready";
          uiStateEvent("ready", false);
        }
        return uiState.state;
      }

      const srvNorm = normalizeServerUiState(res.data, curLocal.quickPrefs?.pwSlot);
      const srvSig = stableJson(srvNorm);

      if (!hadLocalExtras) {
        // Case B: Server populated, fresh browser / cleared cache
        const merged = threeWayMergeUiState(bootRemoteCopy, curLocal, srvNorm);
        const changed = applyMergedUiState(merged, { rawServerMarks: res.data?.vaultMarks });
        uiState.version = srvVer;
        uiState.epoch = srvEpoch;
        uiState.rev = srvRev;
        uiState.updatedAt = typeof res.updatedAt === "string" ? res.updatedAt : null;
        uiState.baseData = deepClone(srvNorm);
        uiState.syncedSig = srvSig;
        uiState.state = "ready";
        writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
        if (stableJson(remoteUiStateCopy(extras)) !== uiState.syncedSig) scheduleUiStateSync(0);
        uiStateEvent("ready", changed);
        return uiState.state;
      }

      if (!meta) {
        // Case C: Second browser with pre-existing localStorage (non-destructive first-time union merge)
        const merged = unionMergeUiState(curLocal, srvNorm, { preferLocal: false });
        const changed = applyMergedUiState(merged, { rawServerMarks: res.data?.vaultMarks });
        uiState.version = srvVer;
        uiState.epoch = srvEpoch;
        uiState.rev = srvRev;
        uiState.updatedAt = typeof res.updatedAt === "string" ? res.updatedAt : null;
        uiState.baseData = deepClone(srvNorm);
        uiState.syncedSig = srvSig;
        uiState.state = "ready";
        writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
        if (stableJson(remoteUiStateCopy(extras)) !== uiState.syncedSig) scheduleUiStateSync(0);
        uiStateEvent("ready", changed);
        return uiState.state;
      }

      // Case D: Normal reload with saved meta
      const wentBack = Boolean(
        (meta.epoch && srvEpoch && meta.epoch !== srvEpoch) ||
        srvVer < meta.version
      );
      if (wentBack) {
        const merged = unionMergeUiState(curLocal, srvNorm, { preferLocal: true });
        const changed = applyMergedUiState(merged, { rawServerMarks: res.data?.vaultMarks });
        uiState.version = srvVer;
        uiState.epoch = srvEpoch;
        uiState.rev = srvRev;
        uiState.updatedAt = typeof res.updatedAt === "string" ? res.updatedAt : null;
        uiState.baseData = deepClone(srvNorm);
        uiState.syncedSig = srvSig;
        uiState.state = "ready";
        writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
        scheduleUiStateSync(0);
        if (!uiState.wentBackWarned) {
          uiState.wentBackWarned = true;
          uiStateEvent("warn", changed, "检测到本地工作区数据库已重置或回退到旧版本，已自动保留并合并当前页面的非敏感配置");
        } else {
          uiStateEvent("ready", changed);
        }
        return uiState.state;
      }

      // Same epoch and srvVer >= meta.version
      let merged;
      if (srvVer === meta.version && (!meta.rev || !srvRev || meta.rev === srvRev)) {
        // Server unchanged since last sync: keep unsaved local edits (e.g. crash before PUT landed).
        merged = curLocal;
        if (Array.isArray(srvNorm.vaultMarks) && srvNorm.vaultMarks.length) {
          merged = deepClone(curLocal);
          merged.vaultMarks = Array.from(new Set([...(curLocal.vaultMarks || []), ...srvNorm.vaultMarks])).sort().slice(0, UI_STATE_MAX_MARKS);
        }
      } else {
        // Server advanced while closed: adopt server overlaid with any edits made during async boot.
        merged = threeWayMergeUiState(bootRemoteCopy, curLocal, srvNorm);
      }
      const changed = applyMergedUiState(merged, { rawServerMarks: res.data?.vaultMarks });
      uiState.version = srvVer;
      uiState.epoch = srvEpoch;
      uiState.rev = srvRev;
      uiState.updatedAt = typeof res.updatedAt === "string" ? res.updatedAt : null;
      uiState.baseData = deepClone(srvNorm);
      uiState.syncedSig = srvSig;
      uiState.state = "ready";
      writeUiStateMeta(uiState.epoch, uiState.version, uiState.rev);
      if (stableJson(remoteUiStateCopy(extras)) !== uiState.syncedSig) scheduleUiStateSync(0);
      uiStateEvent("ready", changed);
      return uiState.state;
    })().finally(() => {
      uiState.loadPromise = null;
      if (uiState.pending && uiState.state === "ready" && !uiState.busy) {
        uiState.pending = false;
        scheduleUiStateSync(UI_STATE_DEBOUNCE_MS);
      }
    });
    return uiState.loadPromise;
  }

  async function flushUiState() {
    if (!engineCap("uiState")) return false;
    if (uiState.loadPromise) await uiState.loadPromise;
    if (uiState.state === "idle" || uiState.state === "error") await initUiState();
    if (uiState.state !== "ready") return false;
    if (uiState.timer) { clearTimeout(uiState.timer); uiState.timer = 0; }
    return await pushUiState();
  }

  function getUiStateStatus() {
    const supported = engineCap("uiState");
    let dirty = false;
    if (supported && uiState.state === "ready") {
      try { dirty = stableJson(remoteUiStateCopy(extras)) !== uiState.syncedSig; } catch {}
    }
    return {
      state: uiState.state,
      supported,
      version: uiState.version,
      epoch: uiState.epoch,
      rev: uiState.rev,
      updatedAt: uiState.updatedAt,
      dirty,
      busy: uiState.busy,
      lastErr: uiState.lastErr,
    };
  }

  // The secret of field `field` of item `id` ("qp" slot | "acct" id | "pool" id | "pmeta" window id |
  // "snap" id) is held in the vault but not loaded on this page yet (the vault is loading or
  // unavailable). A field that is merely empty is not pending. Stored extras older than the marks:
  // any empty field may be.
  function secretPending(kind, id, field) {
    if (vault.state === "ready") return false;
    const key = JSON.stringify([kind, String(id || ""), field]);
    const slot = secretSlots(extras).find((s) => s.key === key);
    if (!slot || slotHolds(slot, slot.obj[slot.field])) return false;
    return vault.marks.has(key) || (!vault.marksKnown && !vault.noVault);
  }

  // The default proxy's password slot of extras (null without a default proxy).
  const qpSlotOf = (ex) => secretSlots(ex).find((s) => isQpKey(s.key) && s.field === "proxyPassword") || null;

  // The default proxy's refresh URL is vaulted but not loaded here.
  function quickRefreshPending() {
    const qp = extras.quickPrefs;
    if (vault.state === "ready" || !qp || typeof qp !== "object" || !String(qp.proxy || "").trim()) return false;
    return secretPending("qp", qpSlotId(qp), "proxyRefreshUrl");
  }

  // Quick create must wait for the vault: the default proxy's password is vaulted but not loaded, or
  // (older UI) the whole default proxy is.
  function quickProxyPending() {
    if (vault.state === "ready") return false;
    const qp = extras.quickPrefs;
    if (!qp || typeof qp !== "object") return false;
    const px = String(qp.proxy || "").trim();
    if (px) return secretPending("qp", qpSlotId(qp), "proxyPassword");
    return retiredQpStripped && !vault.permanent;
  }

  // The default proxy had a saved password (marked here) that the vault, read fine, does not hold
  // (deleted elsewhere, the engine's data reset, or saved while the vault could not be written and
  // the page closed): quick create must not post the proxy without it.
  function quickProxyLost() {
    if (vault.state !== "ready" || !vault.qpLostKey) return false;
    const s = qpSlotOf(extras);
    return Boolean(s) && s.key === vault.qpLostKey && !slotHolds(s, s.obj[s.field]);
  }

  // Whether the default proxy had a saved password (loaded, not loaded yet, or lost): the prefs
  // dialog must not drop it silently when its endpoint is edited.
  function quickProxyHadPassword() {
    const s = qpSlotOf(extras);
    if (!s) return false;
    return slotHolds(s, s.obj[s.field]) || quickProxyPending() || quickProxyLost();
  }

  // Waits for the vault read in flight, or reads it again after a passing outage (not when the engine
  // has no vault at all). Resolves with the state.
  async function ensureVault() {
    if (vault.state === "ready") return vault.state;
    if (vault.loadPromise) { await vault.loadPromise; return vault.state; }
    if (vault.state === "idle" || (vault.state === "unavailable" && !vault.permanent)) {
      vault.retryAt = 0;
      await initVault();
    }
    return vault.state;
  }

  // `sync` false: localStorage only (the caller writes the vault itself).
  function saveExtras(sync = true) {
    let ok = true;
    try {
      writeExtras();
      localStorage.setItem("km_theme", extras.theme || "light");
      localStorage.setItem("km_favorites", JSON.stringify(extras.favorites || []));
    } catch (e) {
      const msg = e?.name === "QuotaExceededError"
        ? "浏览器本地存储空间已满 (QuotaExceededError)，请清理回收站或缓存后重试"
        : (e?.message || "本地存储不可用");
      try {
        window.dispatchEvent(new CustomEvent("kameleo:storage-error", { detail: { message: msg, error: e } }));
      } catch {}
      ok = false;
    }
    if (sync) {
      scheduleVaultSync();
      scheduleUiStateSync();
    }
    return ok;
  }

  // A GET the engine does not answer within GET_TIMEOUT_MS fails with err.timeout = true (and is
  // aborted, which frees its connection): a hung engine then shows up as a failed refresh (offline
  // state, the 5s poll goes on) instead of holding the poll and the browser's connections for good.
  // Writes have no deadline (a start or a kernel install can legitimately take long).
  // `opts.timeoutMs`: another deadline for that GET.
  const GET_TIMEOUT_MS = 10000;
  async function apiFetch(path, opts = {}) {
    const headers = opts.headers ? { ...opts.headers } : {};
    if (API_TOKEN) headers["X-Kameleo-Token"] = API_TOKEN;
    const fetchOpts = { ...opts, headers };
    delete fetchOpts.timeoutMs;
    const getMs = Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : GET_TIMEOUT_MS;
    if (opts.json !== undefined) {
      headers["Content-Type"] = "application/json";
      fetchOpts.body = JSON.stringify(opts.json);
      delete fetchOpts.json;
    }
    let timer = 0;
    let deadline = null;
    if (String(opts.method || "GET").toUpperCase() === "GET" && !opts.signal) {
      const ctl = new AbortController();
      fetchOpts.signal = ctl.signal;
      // Raced as well as aborted: a fetch that ignores the abort still fails on time.
      deadline = new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`引擎 ${getMs / 1000} 秒内无响应`);
          err.timeout = true;
          reject(err);
          ctl.abort();
        }, getMs);
      });
    }
    const timed = (p) => (deadline ? Promise.race([p, deadline]) : p);
    let resp, text;
    try {
      resp = await timed(fetch(path, fetchOpts));
      text = await timed(resp.text());
    } finally {
      if (timer) clearTimeout(timer);
    }
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!resp.ok) {
      // The engine's own error text (`{"error": "..."}`) is the message; status and body ride along
      // (additive) so callers can tell a 409 (running / conflict) from a 404 or a 500.
      const err = new Error((data && typeof data === "object" && typeof data.error === "string" && data.error) || resp.statusText || `HTTP ${resp.status}`);
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // ---- Secrets vault sync ---------------------------------------------------------------------
  function parseVaultData(data) {
    const known = new Map();
    const foreign = Object.create(null);
    if (data && typeof data === "object" && !Array.isArray(data)) {
      for (const k of Object.keys(data)) {
        if (k === VAULT_NS) continue;
        safeSetProp(foreign, k, data[k]);
      }
      const ours = data[VAULT_NS];
      if (ours && typeof ours === "object" && Array.isArray(ours.entries)) {
        for (const e of ours.entries) {
          if (Array.isArray(e) && e.length === 2 && typeof e[0] === "string" && typeof e[1] === "string" && e[1]) known.set(e[0], e[1]);
        }
      }
    }
    return { known, foreign };
  }

  function buildVaultData(entries) {
    const data = Object.create(null);
    for (const k of Object.keys(vault.foreign)) safeSetProp(data, k, vault.foreign[k]);
    safeSetProp(data, VAULT_NS, { schema: VAULT_SCHEMA, entries: Array.from(entries.entries()) });
    return data;
  }

  // What the vault should hold now: what it holds, with this page's items written over it (a field
  // emptied here, an item removed here since the last sync or a tombstone, or a retired key is
  // deleted; items this page never had, e.g. another browser's, are kept). So is a key this page
  // deleted itself (vault.cleared) that the vault holds again: only a vault that went back does (a
  // newer value saved elsewhere leaves that set in the merge, or in vaultWentBack, first).
  // `tombs`: the tombstones this write is done with (markVaultSynced drops them once it landed). A
  // fingerprinted one deletes its key only on a match, a stored one stays pending while the vault's
  // lineage is unknown (tombVerdict); the others delete as before.
  function nextVaultEntries() {
    trackTombs();
    const local = collectSecrets(extras);
    noteSeenMap(local);
    const slots = new Set(secretSlots(extras).map((s) => s.key));
    const tombs = new Set();
    const dead = new Set();
    for (const k of vault.prune) {
      const verdict = tombVerdict(k);
      if (verdict === "pending") continue;
      tombs.add(k);
      if (verdict === "delete") dead.add(k);
    }
    const next = new Map(vault.known);
    for (const k of Array.from(next.keys())) {
      if (slots.has(k)) {
        if (!local.has(k)) next.delete(k);
      } else if (vault.localSlots.has(k) || dead.has(k) || k === RETIRED_QP_KEY || vault.retire.has(k) || vault.cleared.has(k)) {
        next.delete(k);
      }
    }
    for (const [k, v] of local) next.set(k, v);
    return { next, local, slots, tombs };
  }

  // Writes the extras copy again when the marks changed (or became known), so a later page load
  // knows which fields hold a secret.
  function persistMarks() {
    const before = vault.marksKnown ? JSON.stringify(Array.from(vault.marks).sort()) : "";
    const after = JSON.stringify(Array.from(currentMarks(extras)).sort());
    if (before === after) return;
    try { writeExtras(); } catch {}
  }

  // Tombstones done with here (a write deleted their keys, or a merge kept another page's newer
  // value) leave the stored copy at once, not at its next write (which may never come): the next
  // page of this origin (a reload, a second tab, the next day) would load them back and its first
  // write would delete those keys whatever the vault holds by then, e.g. a rotation URL saved for
  // the same window from another browser profile since. Only those keys are taken out of what is
  // stored; nothing is rewritten from this page's memory (no other field changes, nothing is added,
  // a copy written meanwhile by another tab of this origin is otherwise kept as it is).
  // Both stored forms: vaultTombs (keys) and vaultTombsFp ([key, fingerprint] pairs).
  function unstoreTombs(keys) {
    const drop = new Set(keys || []);
    if (!drop.size) return;
    try {
      const raw = localStorage.getItem(LS_EXTRAS_KEY);
      if (!raw) return;
      const stored = JSON.parse(raw);
      if (!stored || typeof stored !== "object") return;
      let changed = false;
      const strip = (field, keyOf) => {
        if (!Array.isArray(stored[field])) return;
        const left = stored[field].filter((e) => !drop.has(keyOf(e)));
        if (left.length === stored[field].length) return;
        changed = true;
        if (left.length) stored[field] = left;
        else delete stored[field];
      };
      strip("vaultTombs", (k) => k);
      strip("vaultTombsFp", (e) => (Array.isArray(e) ? e[0] : undefined));
      if (changed) localStorage.setItem(LS_EXTRAS_KEY, JSON.stringify(stored));
    } catch {}
  }

  // This page's own tombstones that got another fingerprint (a lineage read after they were made, a
  // write of this page in flight when they were made) are stored in that form at once, the same way
  // (only those keys): a copy stored before would otherwise delete blindly, or not the value this
  // page removed, if the write fails and the page closes before its next save.
  function restampTombs(keys) {
    if (!keys.length) return;
    try {
      const raw = localStorage.getItem(LS_EXTRAS_KEY);
      if (!raw) return;
      const stored = JSON.parse(raw);
      if (!stored || typeof stored !== "object") return;
      const plain = Array.isArray(stored.vaultTombs) ? stored.vaultTombs.filter((k) => !keys.includes(k)) : [];
      const fps = Array.isArray(stored.vaultTombsFp) ? stored.vaultTombsFp.filter((e) => !(Array.isArray(e) && keys.includes(e[0]))) : [];
      for (const k of keys) {
        if (!vault.prune.has(k)) continue;
        const fp = vault.ownFp.get(k);
        if (fp) fps.push([k, fp]);
        else if (!vault.own.get(k)) plain.push(k);
      }
      const before = JSON.stringify([stored.vaultTombs || [], stored.vaultTombsFp || []]);
      if (JSON.stringify([plain, fps]) === before) return;
      if (plain.length) stored.vaultTombs = plain;
      else delete stored.vaultTombs;
      if (fps.length) stored.vaultTombsFp = fps;
      else delete stored.vaultTombsFp;
      localStorage.setItem(LS_EXTRAS_KEY, JSON.stringify(stored));
    } catch {}
  }

  // `prev`: what the vault held before this page's write (none: nothing was written).
  function markVaultSynced(local, slots, tombs, prev = null) {
    // This page's own deletions (vault.cleared): what its write took out of the vault. A key it
    // holds a value for now is none.
    if (prev) for (const k of prev.keys()) if (!vault.known.has(k)) noteCleared(k, prev.get(k));
    for (const k of local.keys()) vault.cleared.delete(k);
    vault.localSlots = slots;
    vault.syncedSig = secretsSig(local);
    vault.conflicts = 0;
    if (vault.conflictTimer) { clearTimeout(vault.conflictTimer); vault.conflictTimer = 0; }
    // The tombstones this write applied are done, here and in the stored copy (with plaintext still
    // pending, the block below rewrites the whole copy anyway). Only after a write that succeeded (or
    // had nothing to change): a failed one leaves them stored for the next write or the next load.
    for (const k of tombs || []) {
      if (vault.own.has(k) && vault.seenVals.has(k) && !vault.known.has(k)) vault.cleared.add(k);
      dropTomb(k);
    }
    if (!vault.legacy) unstoreTombs(tombs);
    vault.retire.clear(); // written without them (or they were gone already)
    // An item removed while this write was in flight (解除代理绑定 removes window records between its
    // awaited engine writes and saves only after its loop) is a tombstone before anything below
    // adopts a URL: the removal is never undone. Items that were still slots when this write was
    // built were fingerprinted against the vault before it: their tombstones are about what this
    // write put there.
    trackTombs();
    const inFlight = Array.from(vault.prune).filter((k) => slots.has(k) && vault.own.has(k));
    inFlight.forEach(fingerprintOwn);
    restampTombs(inFlight);
    // A write that claimed an unclaimed file gave the vault its lineage: fingerprinted tombstones
    // left pending until then are settled against it now (a value they leave gets its record).
    if (settleFpTombs()) {
      const n = adoptWindowRefreshUrls(extras);
      if (n && vault.state === "ready") vaultEvent("changed", "", { count: n });
    }
    noteSeenVault();
    if (vault.wentBack) {
      // The vault that went back holds this page's secrets now: said once (a count, never a value).
      vault.wentBack = false;
      if (local && local.size) vaultEvent("warn", `加密存储已被重置或换成了旧副本，已将本页的 ${local.size} 项密码 / 2FA 密钥 / 代理刷新 URL 重新保存`);
    }
    if (vault.legacy) {
      // Plaintext left by an older UI is dropped from localStorage key by key once the vault holds
      // the field's current value (that plaintext, a newer value typed here, or its removal).
      for (const [k, v] of Array.from(vault.legacy.entries())) {
        if (vault.known.get(k) === v || !local.has(k) || local.get(k) !== v) vault.legacy.delete(k);
      }
      if (!vault.legacy.size) {
        vault.legacy = null;
        try { writeExtras(); } catch {}
        vaultEvent("migrated", `已将 ${vault.legacyCount} 项密码 / 2FA 密钥 / 代理刷新 URL 移入引擎加密存储，浏览器本地存储中的明文已删除`, { count: vault.legacyCount });
      } else {
        try { writeExtras(); } catch {}
      }
    }
  }

  // 409 on a write (or the read after an outage, see initVault): another page wrote the vault after
  // `base` (what it held at this page's last read or write; vault.known is now the vault's current
  // content). Three-way merge per key: a field changed here since then keeps this page's value (or
  // its removal); a field not changed here takes the vault's current value (or its removal), in
  // memory too; an item removed here (or a tombstone) is deleted only if nobody changed its secret
  // meanwhile.
  function mergeAfterConflict(base) {
    const server = vault.known;
    let changed = 0;
    // A key this page deleted (vault.cleared) that another page has saved a value for since: that
    // value is taken below (filled in, or adopted), so the deletion is no longer this page's.
    for (const k of Array.from(vault.cleared)) if (server.has(k) && server.get(k) !== base.get(k)) vault.cleared.delete(k);
    for (const s of secretSlots(extras)) {
      const cur = s.obj[s.field];
      const L = slotHolds(s, cur) ? cur : undefined;
      if (L !== base.get(s.key)) {
        // Changed here (kept): a field emptied here is this page's own deletion (vault.cleared), even
        // where the vault lacks the key by now as well (then no write of this page deletes it).
        if (L === undefined) noteCleared(s.key, base.get(s.key), server.get(s.key));
        else vault.cleared.delete(s.key);
        continue;
      }
      const S = server.get(s.key);
      if (S === L) continue;
      s.obj[s.field] = S === undefined ? "" : S;
      changed++;
    }
    for (const k of Array.from(vault.localSlots)) if (server.get(k) !== base.get(k)) vault.localSlots.delete(k);
    const dropped = [];
    // A tombstone whose key the vault lacks by now as well stays this page's deletion (vault.cleared).
    for (const k of Array.from(vault.prune)) if (server.get(k) !== base.get(k)) { dropTomb(k); dropped.push(k); if (!server.has(k)) noteCleared(k, base.get(k)); }
    // Final whether a write follows or not (the re-try can fail, the prune's re-read can find nothing
    // to write, a load after an outage can fail to write): the stored copy drops them now too, or the
    // next load of this origin would delete the value this merge kept.
    unstoreTombs(dropped);
    // A window removed here whose URL another page changed meanwhile keeps that URL (its tombstone was
    // just dropped): it gets its record now, not at the next read, so an untouched drawer / editor
    // save in between keeps the URL instead of writing an empty one over it.
    changed += adoptWindowRefreshUrls(extras);
    if (changed) vaultEvent("changed", "", { count: changed });
  }

  // Before a merge against `base` (the load after an outage, the re-read after a 409, the prune's
  // re-read): a vault older than this page last knew it, i.e. a lower version than `prevVersion`, or
  // version 0 and empty where this page knew entries, was not edited by another page. vault.bin was
  // deleted or quarantined (the engine starts again at {version 0, {}}) or replaced by an older
  // copy. A three-way merge would read every secret missing from it as "removed elsewhere" and clear
  // it here too, though this page's memory may be its last copy. So it is a new vault, as at a first
  // load: only this page's empty fields are filled from it (this page's values win), nothing is
  // merged, and the next write (on its version) saves every secret of this page again; no prune runs
  // against it before that (vault.wentBack). Returns true when the vault went back (the caller then
  // does not merge).
  // Not filled: a field empty here although `prevKnown` (the vault as this page last read or wrote it)
  // holds its key. It was emptied on purpose since then (cleared here, e.g. the very save whose write
  // met the older copy), and an older copy that still holds the old value must not bring it back: the
  // field stays empty, so the next write deletes the key (an empty slot). Nor a key this page deleted
  // itself before (vault.cleared): its write succeeded before the older copy came, so prevKnown no
  // longer holds it; that copy's value stays out of memory (a record removed here is not adopted back
  // either) and the next write deletes it again.
  // With both lineages known (`prevEpoch`: the vault.epoch `prevKnown` came with; engines with
  // vaultRev) they decide instead of the version: the engine gives every vault.bin it did not write
  // itself (deleted and created again, replaced, restored) a new epoch, and two reads with the same
  // epoch are linked by its own CAS writes. So the same epoch is the normal merge (a lower version
  // anyway still counts as gone back), and another epoch is a vault that went back whatever its
  // version: an older copy written up to this page's version by another page meanwhile would
  // otherwise be merged, clearing here what this page added after the copy was made. Without both (an
  // older engine, a base read before the engine had them, an unclaimed file) the version decides.
  // With the lineages known, another lineage may also have been written by other pages since (an
  // older copy written past this page's version, a vault.bin deleted and created again): a key this
  // page deleted itself (vault.cleared) stays deleted whenever the vault holds any value this page
  // has seen or written for it during this session (seenVals: both the last deleted value and any
  // earlier value brought back by an older copy or a stale page). A value this page never saw is
  // treated as saved elsewhere since and leaves vault.cleared (filled in, adopted, kept), as a
  // three-way merge would have taken it. (An older backup holding a value this page never saw in
  // this session cannot be told from a new one and is kept.) Without the lineages every such key
  // stays deleted.
  function vaultWentBack(prevVersion, prevKnown, prevEpoch = null) {
    const lineage = typeof prevEpoch === "string" && prevEpoch !== "" && typeof vault.epoch === "string" && vault.epoch !== "";
    const back = lineage
      ? vault.epoch !== prevEpoch || vault.version < prevVersion
      : vault.version < prevVersion || (vault.version === 0 && !vault.known.size && prevKnown.size > 0);
    if (!back) return false;
    vault.wentBack = true;
    vault.syncedSig = ""; // nothing of this page is known to be in that vault: the next sync writes it all
    if (lineage) {
      for (const k of Array.from(vault.cleared)) {
        if (vault.known.has(k) && !hasSeenVal(k, vault.known.get(k))) vault.cleared.delete(k);
      }
    }
    let n = applySecrets(extras, vault.known, (k) => prevKnown.has(k) || vault.cleared.has(k));
    if (lineage) n += adoptWindowRefreshUrls(extras);
    if (n && vault.state === "ready") vaultEvent("changed", "", { count: n });
    return true;
  }

  // After the one immediate re-try, a write that still conflicts is tried again after a growing
  // pause (re-read and merged each time), a few times at most.
  function retryAfterConflict() {
    vault.conflicts += 1;
    if (vault.conflicts > VAULT_CONFLICT_MAX) {
      vault.conflicts = 0;
      vaultEvent("err", "加密存储多次被其他页面同时修改，本次修改的密码暂存在本页内存中、尚未保存；请关闭其他 Kameleo 页面后重新保存");
      return;
    }
    if (vault.conflicts === 1) vaultEvent("warn", "加密存储被其他页面同时修改，稍后自动重试保存");
    const delay = Math.min(60000, 2000 * 2 ** (vault.conflicts - 1)) + Math.floor(Math.random() * 1500);
    if (vault.conflictTimer) clearTimeout(vault.conflictTimer);
    vault.conflictTimer = setTimeout(() => {
      vault.conflictTimer = 0;
      pushVault().catch((e) => vaultUnavailable(e));
    }, delay);
  }

  // A key an earlier build wrote (the whole quick-create proxy string) fills the split fields.
  function adoptRetired() {
    retiredQpStripped = false;
    const old = vault.known.get(RETIRED_QP_KEY);
    const qp = extras.quickPrefs;
    if (!old || !qp || typeof qp !== "object" || qp.proxyPassword) return;
    const sp = splitProxyPassword(old);
    if (sp.password && (!qp.proxy || qp.proxy === sp.text)) {
      qp.proxy = sp.text;
      qp.proxyPassword = sp.password;
      if (sp.refreshUrl && !qp.proxyRefreshUrl) qp.proxyRefreshUrl = sp.refreshUrl;
    }
  }

  // An earlier build's endpoint-only key fills this browser's empty slot for the same endpoint (read
  // only: the key stays for any other browser that still uses it). So does this browser's own key
  // from the build that kept the refresh URL in the endpoint text (qpLegacyText); that one is then
  // deleted (retire).
  function adoptEndpointQp() {
    const qp = extras.quickPrefs;
    if (!qp || typeof qp !== "object" || !String(qp.proxy || "").trim()) return;
    const legacy = qpLegacyText && splitProxyPassword(qpLegacyText).text === String(qp.proxy).trim() ? qpLegacyText : "";
    const oldSlot = legacy && QP_SLOT_RE.test(String(qp.pwSlot || "")) ? JSON.stringify(["qp", qpSlotId({ pwSlot: qp.pwSlot, proxy: legacy }), "proxyPassword"]) : "";
    if (oldSlot && vault.known.has(oldSlot)) vault.retire.add(oldSlot);
    if (qp.proxyPassword) return;
    const keys = [qpEndpointKey(qp)];
    if (oldSlot) keys.unshift(oldSlot);
    if (legacy) keys.push(qpEndpointKey({ proxy: legacy }));
    for (const k of keys) {
      const v = vault.known.get(k);
      if (typeof v === "string" && v) { qp.proxyPassword = v; return; }
    }
  }

  // `known`: only fields known to hold a vaulted secret (not every empty field of older extras; an
  // engine with no vault at all can only hold what an earlier engine saved, i.e. marked fields).
  function anySecretPending(known = false) {
    const loose = !known && !vault.noVault;
    if (loose && retiredQpStripped && !String(extras.quickPrefs?.proxy || "").trim()) return true;
    return secretSlots(extras).some((s) => !slotHolds(s, s.obj[s.field]) && (vault.marks.has(s.key) || (loose && !vault.marksKnown)));
  }

  function vaultUnavailable(e) {
    const wasReady = vault.state === "ready";
    vault.state = "unavailable";
    const st = Number(e && e.status) || 0;
    const denied = st === 401 || st === 403;
    const permanent = denied || st === 404 || st === 405 || st === 501;
    vault.permanent = permanent;
    vault.noVault = permanent && !denied; // the engine has no vault (an older build)
    vault.retryAt = permanent ? 0 : Date.now() + VAULT_RETRY_MS;
    // A passing outage: read the vault again later even if nothing is saved meanwhile (the secrets
    // this page lacks come back then).
    if (!permanent && !vault.retryTimer) {
      vault.retryTimer = setTimeout(() => {
        vault.retryTimer = 0;
        if (vault.state === "unavailable" && vault.retryAt) { vault.retryAt = 0; initVault(); }
      }, VAULT_RETRY_MS);
    }
    if (!vault.warned) {
      vault.warned = true;
      const why = String((e && e.message) || "引擎无响应");
      const reason = why.length > 60 ? `${why.slice(0, 60)}…` : why;
      const saved = !wasReady && anySecretPending() ? "已保存的账号密码、2FA 密钥和代理密码暂时无法读取；" : "";
      vaultEvent("warn", denied
        ? `无权读取引擎加密存储（HTTP ${st}，令牌无效或不是同一 Windows 用户）：${saved}新填写的密码只保存在本页内存中，请刷新页面后重试`
        : permanent
          ? `当前引擎不支持加密存储：${saved}新填写的账号密码、2FA 密钥和代理密码只保存在本页内存中，刷新页面后需重新填写`
          : vaultBusy(e)
            ? "加密存储正忙（可能有另一个 Kameleo 引擎在使用同一个数据目录），稍后自动重试"
            : `加密存储暂不可用（${reason}）：${saved}新填写的密码暂存在本页内存中，恢复连接后自动载入并保存`, { permanent });
    }
    vaultEvent("state", "");
  }

  // The engine waited too long for the vault's locks (v2.1.5: 500 vault_io "Vault I/O error: vault is
  // busy (…)", e.g. another engine process on the same data dir holds vault.lock): a passing outage
  // like any other (retried), told in its own words instead of the engine's English text.
  function vaultBusy(e) {
    const msg = e && e.data && typeof e.data === "object" ? e.data.error : "";
    return Number(e && e.status) === 500 && typeof msg === "string" && /(?:^|: )vault is busy \(/.test(msg);
  }

  // The rev / epoch of an answer of /api/vault that also gives (or set) the content this page now
  // holds: a GET, or a PUT that succeeded (then the epoch is the lineage of what this page wrote: a
  // null -> E change is this page's own write claiming the file, not another vault). An answer
  // without them (an engine without vaultRev) leaves none held, and so does any answer once health
  // said the engine has no vaultRev (another build swapped in: the next read of an engine with it
  // takes them up again). Before the first health answer, an answer carrying them can only come
  // from an engine that has them. A 409's own rev / epoch are not taken: it carries no content (an
  // epoch taken without it would pair this page's old content with a new lineage), and the re-read
  // right after it takes all of them together.
  function noteVaultRev(res) {
    const id = (v) => v === null || (typeof v === "string" && v !== "" && v.length <= 128);
    const ok = !(engineCaps.known && !engineCaps.vaultRev) && res && typeof res === "object" && id(res.rev) && id(res.epoch);
    vault.revHeld = Boolean(ok);
    vault.rev = ok ? res.rev : null;
    vault.epoch = ok ? res.epoch : null;
  }
  function forgetVaultRev() {
    vault.revHeld = false;
    vault.rev = null;
    vault.epoch = null;
  }

  // The body of every PUT /api/vault: baseRev only while this page holds a rev from the engine's
  // last answer (see noteVaultRev); without one the body is exactly what older engines know.
  function vaultPutBody(baseVersion, entries) {
    const body = { baseVersion, data: buildVaultData(entries) };
    if (vault.revHeld) body.baseRev = vault.rev;
    return body;
  }

  // The engine gives each vault request 10 s to get the vault's locks and then answers 500 "vault is
  // busy (…" (vaultBusy); a read must wait longer than that, or its own deadline always comes first.
  const VAULT_GET_TIMEOUT_MS = 15000;
  async function fetchVault() {
    const res = await apiFetch("/api/vault", { timeoutMs: VAULT_GET_TIMEOUT_MS });
    if (!res || typeof res !== "object" || !Number.isFinite(Number(res.version))) {
      const err = new Error("加密存储返回格式无效");
      err.status = 0;
      throw err;
    }
    const parsed = parseVaultData(res.data);
    // Capture any record removed locally during the await (e.g. 解除代理绑定 between engine writes,
    // before its final saveExtras) against the vault this page held BEFORE replacing vault.known, so
    // it is fingerprinted for the old value and never marks an incoming unseen value as seen.
    trackTombs();
    vault.version = Number(res.version);
    vault.known = parsed.known;
    vault.foreign = parsed.foreign;
    noteVaultRev(res);
    vault.everRead = true;
    // Every read (the load, the re-read after a 409, the prune's re-read): rotation URLs saved from
    // other browser profiles get their record here before anything merges or writes. Once loaded,
    // open views are told (the load itself says "ready" when it is done).
    // A fingerprinted tombstone whose value is unseen/different by now (a stored one: also gone) is
    // settled first (BEFORE callers record vault.known into seenVals), so that value is adopted /
    // kept. Callers MUST finish vaultWentBack / mergeAfterConflict before calling noteSeenVault().
    // This page's own tombstones made while no lineage was known (before the first read, an unclaimed
    // file) take the one just read, with the value it holds: deleted at the next write as before, but
    // a stored copy (the write fails, the page closes) deletes only that value, not a newer one.
    // So does one made under another lineage whose verdict here is "delete" (the last removed value
    // or an earlier value seen during this session, brought back by an older copy or a stale page):
    // a stored single-fp copy is checked against the lineage the vault has now, so re-stamping moves
    // it to that lineage and the value currently in vault.known.
    settleFpTombs();
    if (typeof vault.epoch === "string" && vault.epoch) {
      const restamp = Array.from(vault.prune).filter((k) => vault.own.has(k) && vault.own.get(k) !== vault.epoch && tombVerdict(k) === "delete");
      restamp.forEach(fingerprintOwn);
      restampTombs(restamp);
    }
    const adopted = adoptWindowRefreshUrls(extras);
    if (adopted && vault.state === "ready") vaultEvent("changed", "", { count: adopted });
    return parsed;
  }

  // One PUT of the current secrets. On 409: re-read, three-way merge, write again at once; a second
  // 409 is re-tried later (retryAfterConflict). `quiet` (the load-time prune): a failure is not
  // reported and not re-tried (the caller drops its deletions; the next page load tries again).
  async function pushVault(quiet = false) {
    if (vault.state !== "ready") return;
    if (vault.busy) { vault.again = true; return; }
    vault.busy = true;
    try {
      for (let attempt = 0; attempt < 2; attempt++) {
        const { next, local, slots, tombs } = nextVaultEntries();
        // Nothing to change (e.g. the tombstones' keys are gone already): no write.
        if (secretsSig(next) === secretsSig(vault.known)) { markVaultSynced(local, slots, tombs); return; }
        try {
          const res = await apiFetch("/api/vault", { method: "PUT", json: vaultPutBody(vault.version, next) });
          if (Number.isFinite(Number(res?.version))) vault.version = Number(res.version);
          const prev = vault.known;
          vault.known = next;
          // With its rev / epoch: what the vault holds now is exactly `next` (a new epoch too: when the
          // engine claimed the file with this write, the content it continues is this page's).
          noteVaultRev(res);
          markVaultSynced(local, slots, tombs, prev);
          return;
        } catch (e) {
          if (e.status === 409 && attempt === 0) {
            // Another tab wrote meanwhile: read it, merge, write again.
            const base = vault.known;
            const baseVersion = vault.version;
            const baseEpoch = vault.epoch;
            try { await fetchVault(); } catch (e2) { if (!quiet) vaultUnavailable(e2); return; }
            const wentBack = vaultWentBack(baseVersion, base, baseEpoch);
            if (!wentBack) mergeAfterConflict(base);
            noteSeenVault();
            if (wentBack && quiet) {
              // Reset / an older copy, not another tab: no merge. The quiet write (the fallback
              // prune's deletions) is not made against it; the regular save right after this one
              // (vault.again) writes this page's secrets into it.
              vault.again = true;
              return;
            }
            continue;
          }
          if (quiet) return;
          if (e.status === 413) vaultEvent("err", "加密存储已超过 8 MiB 上限，本次修改的密码仅保存在内存中");
          else if (e.status === 409) retryAfterConflict();
          else if (!e.status || e.status >= 500 || e.timeout || e.status === 401 || e.status === 403) vaultUnavailable(e);
          else vaultEvent("err", `密码保存到加密存储失败：${e.message || e}`);
          return;
        }
      }
    } finally {
      vault.busy = false;
      if (vault.again) { vault.again = false; scheduleVaultSync(); }
    }
  }

  function scheduleVaultSync() {
    if (vault.state === "unavailable") {
      if (vault.retryAt && Date.now() >= vault.retryAt) { vault.retryAt = 0; initVault(); }
      return;
    }
    if (vault.state !== "ready") return; // loading: the load merges and writes what changed meanwhile
    if (secretsSig(collectSecrets(extras)) === vault.syncedSig && !vault.legacy && !vault.prune.size) return;
    if (vault.timer) return;
    vault.timer = setTimeout(() => { vault.timer = 0; pushVault().catch((e) => vaultUnavailable(e)); }, 0);
  }

  // First load (and retries after an outage): read the vault, fill the secrets this page lacks,
  // then write back whatever is only here (the migration of old localStorage plaintext included) and
  // drop the secrets of items that no longer exist.
  // A read after an outage, once the vault was read before, is a three-way merge against what this
  // page knew then (as after a 409): a secret another page changed or removed meanwhile (e.g. a
  // rotation URL cleared in another browser profile) is taken over here, not written back from this
  // page's stale copy; one changed here meanwhile (cleared included) stays this page's.
  function initVault() {
    if (vault.loadPromise) return vault.loadPromise;
    const wasWarned = vault.warned && vault.state === "unavailable";
    const base = vault.everRead ? vault.known : null;
    const baseVersion = vault.version;
    const baseEpoch = vault.epoch;
    vault.state = "loading";
    vault.loadPromise = (async () => {
      try {
        await fetchVault();
      } catch (e) {
        vaultUnavailable(e);
        return vault.state;
      }
      adoptRetired();
      // Not both: filling every empty field would put back a secret cleared here during the outage.
      // A vault that went back meanwhile (reset / an older copy) is filled like a first load instead
      // (vaultWentBack), and the write below saves this page's secrets into it again.
      if (base) { if (!vaultWentBack(baseVersion, base, baseEpoch)) mergeAfterConflict(base); }
      else applySecrets(extras, vault.known);
      adoptEndpointQp();
      noteSeenVault();
      const loadedSecrets = collectSecrets(extras);
      noteSeenMap(loadedSecrets);
      for (const k of Array.from(pendingRemoteMarks)) {
        if (loadedSecrets.has(k) || vault.cleared.has(k) || vault.prune.has(k)) pendingRemoteMarks.delete(k);
      }
      for (const [k, oldV] of Array.from(remotelyRemovedSlots.entries())) {
        if (!vault.known.has(k) || vault.known.get(k) !== oldV) remotelyRemovedSlots.delete(k);
      }
      const qs = qpSlotOf(extras);
      vault.qpLostKey = qs && !slotHolds(qs, qs.obj[qs.field]) && vault.marks.has(qs.key) && !vault.known.has(qs.key) ? qs.key : "";
      vault.state = "ready";
      vault.permanent = false;
      vault.noVault = false;
      await pushVault(); // writes only what differs (the migration, tombstones, changes made meanwhile)
      persistMarks();
      if (engineCap("uiState") && uiState.state === "ready") scheduleUiStateSync();
      if (wasWarned && vault.state === "ready") {
        vault.warned = false; // a later outage is reported again
        vaultEvent("restored", "加密存储已恢复连接，已载入保存的密码和 2FA 密钥");
      }
      vaultEvent("ready", "");
      return vault.state;
    })().catch((e) => { vaultUnavailable(e); return vault.state; }).finally(() => { vault.loadPromise = null; });
    return vault.loadPromise;
  }

  // A page closing with an unsaved secret or non-secret UI state change still sends it (keepalive; no conflict retry).
  window.addEventListener("pagehide", () => {
    if (vault.state === "ready" && !vault.busy && secretsSig(collectSecrets(extras)) !== vault.syncedSig) {
      try {
        const { next } = nextVaultEntries();
        const headers = { "Content-Type": "application/json" };
        if (API_TOKEN) headers["X-Kameleo-Token"] = API_TOKEN;
        fetch("/api/vault", { method: "PUT", keepalive: true, headers, body: JSON.stringify(vaultPutBody(vault.version, next)) }).catch(() => {});
      } catch {}
    }
    if (engineCap("uiState") && uiState.state === "ready" && !uiState.busy) {
      try {
        const payload = remoteUiStateCopy(extras);
        if (stableJson(payload) !== uiState.syncedSig) {
          const body = JSON.stringify({
            baseVersion: uiState.version,
            baseRev: uiState.version === 0 ? null : uiState.rev,
            data: payload,
          });
          if (utf8ByteLen(body) <= UI_STATE_KEEPALIVE_BYTES) {
            const headers = { "Content-Type": "application/json" };
            if (API_TOKEN) headers["X-Kameleo-Token"] = API_TOKEN;
            fetch("/api/ui-state", { method: "PUT", keepalive: true, headers, body }).catch(() => {});
          }
        }
      } catch {}
    }
  });

  // Tabs of one origin share the stored extras, but each keeps its own copy in memory and every save
  // writes that whole copy: a tab opened before 刷新代理 IP was set to 直连 in another one would write
  // its old choice back with its next unrelated save (and refresh with it meanwhile). So a choice
  // stored by another tab is taken over at once (normalised as sanitizeExtras does), and nothing is
  // written for it (a storage event never saves here, so two tabs cannot set each other off). Only
  // refreshRoute: the other fields keep the last full copy written. Open views are told
  // (kameleo:refresh-route).
  // Not over a route changed here whose write failed (storage full): as in syncStoredRoute it is
  // still this tab's choice, which the next save here that succeeds writes. Another tab's write
  // meanwhile either left the stored route as it was (an unrelated save) or chose this same one
  // (with two routes, the only change from the stored one), so nothing is lost by keeping it.
  window.addEventListener("storage", (e) => {
    try {
      if (e.storageArea !== localStorage || e.key !== LS_EXTRAS_KEY || typeof e.newValue !== "string") return;
      const stored = JSON.parse(e.newValue);
      if (!stored || typeof stored !== "object" || Array.isArray(stored)) return;
      const route = stored.refreshRoute === "direct" ? "direct" : "auto";
      const mine = extras.refreshRoute !== routeSeen;
      routeSeen = route;
      if (mine || extras.refreshRoute === route) return;
      extras.refreshRoute = route;
      window.dispatchEvent(new CustomEvent("kameleo:refresh-route", { detail: { route } }));
    } catch {}
  });
  // The event comes after the other tab's write, as a task: a save here in between (e.g. a poll's)
  // would still write this tab's old choice back over the new one. So every copy of this tab's extras
  // written goes three-way on that one field (storageCopy): a route not changed here since this tab
  // last read or wrote one yields to the stored one, which is taken over; a route changed here is
  // written. Still only refreshRoute, and no write of its own.
  // A route changed here counts as written (routeSeen) only once a write of it landed (writeExtras):
  // after a failed one (storage full) it is still this tab's choice, written by the next save that
  // succeeds, not taken for the stored one's.
  function syncStoredRoute() {
    if (extras.refreshRoute === routeSeen) {
      let route = "";
      try {
        const stored = JSON.parse(localStorage.getItem(LS_EXTRAS_KEY) || "null");
        if (stored && typeof stored === "object" && !Array.isArray(stored)) route = stored.refreshRoute === "direct" ? "direct" : "auto";
      } catch {}
      if (route && route !== extras.refreshRoute) {
        extras.refreshRoute = route;
        routeSeen = route; // read from the stored extras, whether this write lands or not
        // Once the save that takes it is done (no view runs in the middle of one).
        Promise.resolve().then(() => { try { window.dispatchEvent(new CustomEvent("kameleo:refresh-route", { detail: { route } })); } catch {} });
      }
    }
  }

  function getVaultState() {
    return {
      state: vault.state,
      permanent: vault.permanent,
      noVault: vault.noVault,
      version: vault.version,
      pendingMigration: Boolean(vault.legacy),
      entries: vault.known.size,
      pendingSecrets: vault.state === "ready" ? false : anySecretPending(),
    };
  }

  let initStarted = false;
  async function init() {
    initStarted = true;
    try {
      await getHealth();
    } catch {
      // Offline / unreachable: stay in localStorage-only mode; a later health poll picks up uiState.
    }
    if (engineCap("uiState")) {
      try { await initUiState(); } catch {}
    }
    initVault();
    return "live";
  }
  function getMode() { return "live"; }

  // Optional engine features (2.1.3+; proxyRefreshSystemProxy 2.1.4+), from the flags of /api/health.
  // The UI reads health with every list refresh, so the flags are known from the first load on and
  // follow a reconnect to another engine build. A flag counts only when it is literally true: an
  // older engine (flag missing or false) keeps every v2.1.2 behaviour. Never probed with requests
  // instead (probing /api/tools/refresh-proxy would really call a provider's rotation URL).
  // vaultRev (2.1.5+): the vault answers carry rev / epoch (see noteVaultRev).
  // updater (2.2.0+): modular online updater (/api/update/*) and DELETE /api/kernels/{id}.
  // uiState / windowArrange / windowSync (2.3.0+): SQLite non-secret UI state, Win32 window tiling,
  // and hybrid multi-window input synchronizer.
  // debugPipe / pwBridge / scriptRunner / scriptRunnerEnabled (2.4.0+): portless debug pipe
  // transport, Junglefox --pw-bridge mode, and built-in local Script Runner (/api/scripts/*).
  const ENGINE_CAP_FLAGS = Object.freeze([
    "profileIdSnapshot", "proxyRefresh", "profileLastOpenedAt", "proxyRefreshSystemProxy",
    "vaultRev", "updater", "uiState", "windowArrange", "windowSync",
    "debugPipe", "pwBridge", "scriptRunner", "scriptRunnerEnabled",
  ]);
  const engineCaps = {
    known: false,
    profileIdSnapshot: false,
    proxyRefresh: false,
    profileLastOpenedAt: false,
    proxyRefreshSystemProxy: false,
    vaultRev: false,
    updater: false,
    uiState: false,
    windowArrange: false,
    windowSync: false,
    debugPipe: false,
    pwBridge: false,
    scriptRunner: false,
    scriptRunnerEnabled: false,
  };
  async function getHealth() {
    const res = await apiFetch("/api/health");
    // An odd answer (not the health object) keeps what the last good one said.
    if (res && typeof res === "object" && !Array.isArray(res)) {
      engineCaps.known = true;
      ENGINE_CAP_FLAGS.forEach((f) => { engineCaps[f] = res[f] === true; });
      // An engine without it (an older build swapped in) never gets a baseRev, and the lineage of
      // what this page holds is unknown from now on.
      if (!engineCaps.vaultRev) forgetVaultRev();
      if (!engineCaps.uiState) {
        if (uiState.state !== "idle") resetUiStateForDowngrade();
      } else if (uiState.state === "ready" && !uiState.busy && !uiState.loadPromise && !uiState.pullPromise) {
        const sv = Number(res.uiStateVersion);
        if (Number.isInteger(sv) && sv >= 0 && sv !== uiState.version) {
          pullUiStateUpdate().catch(() => {});
        }
      } else if ((uiState.state === "error" || (initStarted && uiState.state === "idle")) && !uiState.loadPromise) {
        initUiState().catch(() => {});
      }
    }
    return res;
  }
  function engineCap(name) {
    return engineCaps.known && ENGINE_CAP_FLAGS.includes(name) && engineCaps[name] === true;
  }

  async function listKernels() {
    return await apiFetch("/api/kernels");
  }

  async function installKernel(archivePath) {
    return await apiFetch("/api/kernels/install", { method: "POST", json: { archivePath } });
  }

  async function deleteKernel(id, force = false) {
    const cleanId = String(id || "").trim();
    if (!cleanId) throw new Error("缺少内核 ID");
    const qs = force === true ? "?force=true" : "";
    return await apiFetch(`/api/kernels/${encodeURIComponent(cleanId)}${qs}`, { method: "DELETE" });
  }

  // --------------------------------------------------------------------------
  // Recycle bin. Engine 2.1.2+ keeps deleted windows whole (cookies, cache, extensions) in its own
  // bin (/api/trash). An engine without that route (GET /api/trash -> 404/405) gets the old flow:
  // a config-only snapshot in extras.liveRecycleCache plus a permanent DELETE. Snapshots the old UI
  // left there stay listed (仅配置快照) next to the engine's bin and restore through POST
  // /api/profiles. The rows handed to the UI never carry proxy.password.
  // --------------------------------------------------------------------------
  const TRASH_CACHE_MS = 15000; // background polls re-read the bin at most this often
  // An engine without /api/trash is asked again after this by a background poll; a read the user
  // asked for (recycle tab, refresh, a delete) asks again after TRASH_CACHE_MS, so one 404 while
  // the engine restarts does not leave the old-engine wording up for long.
  const TRASH_REPROBE_MS = 60000;
  const trash = {
    mode: "unknown", // unknown | server | legacy
    items: [], // display rows of the engine's bin
    ids: new Set(), // their ids
    fetchedAt: 0,
    probedAt: 0,
  };
  // Every window and bin id this page's list reads returned (lower case); the load-time prune
  // (pruneOrphanWindowSecrets) prunes nothing if one of them is missing from all of its own reads.
  const listedIds = new Set();

  function displayRow(src, kind) {
    const row = { ...src };
    delete row.status; // a deleted window does not run
    if (row.proxy && typeof row.proxy === "object" && !Array.isArray(row.proxy)) {
      row.proxy = { ...row.proxy };
      delete row.proxy.password;
    }
    row.trashKind = kind;
    return row;
  }

  function serverTrashRow(it) {
    const prof = it.profile && typeof it.profile === "object" && !Array.isArray(it.profile) ? it.profile : {};
    const row = displayRow(prof, "server");
    row.id = normId(it.id);
    row.name = typeof it.name === "string" && it.name ? it.name : (typeof prof.name === "string" ? prof.name : "");
    row.deletedAt = typeof it.deletedAt === "string" ? it.deletedAt : "";
    const size = Number(it.sizeBytes);
    row.sizeBytes = it.sizeBytes !== null && it.sizeBytes !== undefined && Number.isFinite(size) && size >= 0 ? size : null;
    return row;
  }

  async function fetchTrash() {
    let res;
    try {
      res = await apiFetch("/api/trash");
    } catch (e) {
      if (e.status === 404 || e.status === 405) {
        trash.mode = "legacy";
        trash.items = [];
        trash.ids = new Set();
        trash.probedAt = Date.now();
        return trash.mode;
      }
      throw e;
    }
    if (!res || typeof res !== "object" || !Array.isArray(res.items)) {
      // Not the bin's answer (an old engine's catch-all page): treat as no bin.
      trash.mode = "legacy";
      trash.items = [];
      trash.ids = new Set();
      trash.probedAt = Date.now();
      return trash.mode;
    }
    trash.mode = "server";
    trash.items = res.items
      .filter((it) => it && typeof it === "object" && typeof it.id === "string" && it.id)
      .map(serverTrashRow);
    trash.ids = new Set(trash.items.map((x) => x.id));
    trash.ids.forEach((id) => listedIds.add(id));
    trash.fetchedAt = Date.now();
    return trash.mode;
  }

  async function ensureTrashMode() {
    if (trash.mode === "unknown") await fetchTrash();
    return trash.mode;
  }

  // Before a delete: the irreversible legacy path (config snapshot + permanent DELETE) is taken only
  // when the engine says right now that it has no bin (404/405), never on a remembered answer (one
  // 404 while the engine restarts must not turn every later delete permanent). A failed probe aborts.
  async function trashModeForDelete() {
    if (trash.mode !== "server") await fetchTrash();
    return trash.mode;
  }

  function legacyCache() {
    extras.liveRecycleCache = Array.isArray(extras.liveRecycleCache) ? extras.liveRecycleCache : [];
    return extras.liveRecycleCache;
  }

  // A legacy snapshot of this id that is not also in the engine's bin (the engine's copy wins).
  function legacyIndex(id) {
    const key = normId(id);
    if (!key || trash.ids.has(key)) return -1;
    return legacyCache().findIndex((x) => x && normId(x.id) === key);
  }

  function currentRecycleBin() {
    const legacy = legacyCache()
      .filter((s) => s && typeof s.id === "string" && s.id && !trash.ids.has(normId(s.id)))
      .map((s) => {
        const row = displayRow(s, "legacy");
        row.deletedAt = typeof s.deletedAt === "string" ? s.deletedAt : "";
        row.sizeBytes = null;
        return row;
      });
    const t = (r) => { const v = Date.parse(r.deletedAt || ""); return Number.isFinite(v) ? v : 0; };
    return [...trash.items, ...legacy].sort((a, b) => t(b) - t(a));
  }

  // opts.trash: "cached" (background poll) re-reads the engine's bin only when the last read is older
  // than TRASH_CACHE_MS; anything else re-reads it. A failed bin read never fails the window list.
  async function listProfiles(opts = {}) {
    const now = Date.now();
    const wantTrash = trash.mode === "legacy"
      ? now - trash.probedAt > (opts.trash === "cached" ? TRASH_REPROBE_MS : TRASH_CACHE_MS)
      : trash.mode === "unknown" || opts.trash !== "cached" || now - trash.fetchedAt > TRASH_CACHE_MS;
    const [res] = await Promise.all([
      apiFetch("/api/profiles"),
      wantTrash ? fetchTrash().catch(() => null) : null,
    ]);
    const rawFolders = Array.isArray(res.folders) ? res.folders : [];
    const customFolders = Array.isArray(extras.customFolders) ? extras.customFolders : [];
    const folders = Array.from(new Set([...rawFolders, ...customFolders])).filter(Boolean);
    const profiles = Array.isArray(res.profiles) ? res.profiles : [];
    profiles.forEach((p) => { const id = p && typeof p === "object" ? normId(p.id) : ""; if (id) listedIds.add(id); });
    return {
      profiles,
      folders,
      recycleBin: currentRecycleBin(),
      trashMode: trash.mode,
    };
  }

  function getTrashMode() {
    return trash.mode;
  }

  // Asks the engine again whether it has a bin (before wording a delete prompt for an old engine);
  // a failed read keeps the last answer.
  async function refreshTrashMode() {
    try { await fetchTrash(); } catch {}
    return trash.mode;
  }

  // A window removed outside this UI (POST /api/profiles/{id}/trash then DELETE /api/trash/{id}, or
  // DELETE /api/profiles/{id}: a script, another browser) leaves its rotation URL (which may carry a
  // provider API key) in the vault; only this UI's own purge drops it (forgetPurgedWindows). Once per
  // page load the entries of windows that exist nowhere any more go:
  // - candidates: the "pmeta" keys of the vault as read before the window lists below (a window's key
  //   is written only after the window was created, so each candidate's window existed by then);
  // - kept: every id in a legacy snapshot or in any of these reads: the bin, the window list, the bin
  //   again, and (only if a candidate is left) the same three again PRUNE_RECHECK_MS later (ids
  //   compared lower-cased, as the engine keeps them). The reads are not one snapshot: a window moved
  //   to the bin and back between two of them is in none of a pass, so a live window is lost only if a
  //   script times such double moves in both passes, on a window this page had not listed yet;
  // - no prune at all unless the vault is loaded and every read comes from the real API (an error, an
  //   engine without /api/trash, an empty window list or an odd answer stops it), nor if a window or bin
  //   id this page has listed (listedIds) is in none of the reads (a list cut short, a window moved or
  //   removed meanwhile: the next load tries again), nor for a key changed since the snapshot;
  // - `forget(ids)` drops those windows' per-window extras here (without saving), then one quiet vault
  //   write: a 409 re-reads and deletes only the keys nobody changed meanwhile (others' new entries are
  //   kept); a failure is not reported and its deletions are dropped (the next load tries again).
  // Resolves with the number of vault entries deleted.
  // Engines with health.profileIdSnapshot (2.1.3+) take pruneBySnapshot below instead; the passes
  // here are only the fallback for engines without that flag.
  const PRUNE_RECHECK_MS = 2000;
  async function pruneOrphanWindowSecrets(forget) {
    try {
      if (vault.loadPromise) await vault.loadPromise;
      if (vault.state !== "ready") return 0;
      // The first list refresh normally read health already; if it failed, ask once here.
      if (!engineCaps.known) { try { await getHealth(); } catch {} }
      if (engineCap("profileIdSnapshot")) return await pruneBySnapshot(forget);
      const snap = new Map(); // vault key -> [window id (lower case), value]
      for (const [k, v] of vault.known) {
        let p = null;
        try { p = JSON.parse(k); } catch {}
        if (Array.isArray(p) && p.length === 3 && p[0] === "pmeta" && normId(p[1])) snap.set(k, [normId(p[1]), v]);
      }
      if (!snap.size) return 0;
      const known = new Set();
      const addIds = (list) => {
        for (const it of list) {
          const id = it && typeof it === "object" ? normId(it.id) : "";
          if (!id) throw new Error("row without id");
          known.add(id);
        }
      };
      const addLegacy = () => legacyCache().forEach((s) => { const id = s && typeof s === "object" ? normId(s.id) : ""; if (id) known.add(id); });
      const readBin = async () => {
        const r = await apiFetch("/api/trash");
        if (!r || typeof r !== "object" || !Array.isArray(r.items)) throw new Error("no bin");
        addIds(r.items);
      };
      const readAll = async () => {
        addLegacy();
        await readBin();
        const res = await apiFetch("/api/profiles");
        if (!res || typeof res !== "object" || !Array.isArray(res.profiles) || !res.profiles.length) throw new Error("no window list");
        addIds(res.profiles);
        await readBin();
        addLegacy();
      };
      await readAll();
      if (Array.from(snap.values()).every(([id]) => known.has(id))) return 0;
      await new Promise((resolve) => setTimeout(resolve, PRUNE_RECHECK_MS));
      await readAll();
      // Synchronous from here up to the write (nothing else of this page runs in between).
      for (const id of listedIds) if (!known.has(id)) return 0;
      // Nor against a vault that went back meanwhile (see vaultWentBack) before this page's secrets
      // were written into it again.
      if (vault.state !== "ready" || vault.busy || vault.wentBack) return 0;
      const keys = [];
      const ids = new Set();
      for (const [k, [id, v]] of snap) {
        if (known.has(id) || vault.known.get(k) !== v) continue;
        keys.push(k);
        ids.add(id);
      }
      if (!keys.length) return 0;
      forget(Array.from(ids));
      // Orphans checked just now: deleted whatever fingerprint a tombstone of theirs has.
      keys.forEach((k) => { dropTomb(k); vault.prune.add(k); });
      try {
        await pushVault(true);
      } finally {
        // Written or not, no later write of this page carries these deletions (nor are they its own:
        // vault.cleared).
        keys.forEach((k) => { dropTomb(k); vault.localSlots.delete(k); vault.cleared.delete(k); });
        saveExtras(false);
      }
      return keys.filter((k) => !vault.known.has(k)).length;
    } catch {
      return 0;
    }
  }

  // The same prune on engines with health.profileIdSnapshot (2.1.3+). GET /api/profile-ids answers
  // every window id and every bin id from one database snapshot, so one read replaces the list / bin
  // passes, the 2 s re-check and listedIds above:
  //  1. the vault as this page holds it, version N (read at load, or written by this page since):
  //     its "pmeta" keys are the candidates (a window's key is written only after the window was
  //     created, so each candidate's window existed when that version was read);
  //  2. then the ids: kept = active ∪ trashed ∪ legacy snapshot ids (an id can be in both lists);
  //  3. a candidate whose window is in none of them is an orphan: the vault is written without the
  //     orphans with baseVersion N, so the write lands only on exactly the vault they came from.
  // A 409 (another page wrote the vault in between), or a version this page itself moved on meanwhile,
  // restarts the whole sequence once from a fresh vault read (its new version and candidates) and
  // fresh ids: a deletion worked out against an older vault is never merged into a newer one. Any
  // other failure, an answer that is not two string arrays, two empty lists, or a second conflict
  // prunes nothing (the next page load tries again). Pool / quick-create / account / snapshot keys
  // are never touched; silent in every case. Resolves with the number of vault entries deleted.
  function pmetaCandidates() {
    const snap = new Map(); // vault key -> [window id (lower case), value]
    for (const [k, v] of vault.known) {
      let p = null;
      try { p = JSON.parse(k); } catch {}
      if (Array.isArray(p) && p.length === 3 && p[0] === "pmeta" && normId(p[1])) snap.set(k, [normId(p[1]), v]);
    }
    return snap;
  }
  const isIdList = (a) => Array.isArray(a) && a.every((x) => typeof x === "string");
  // One vault step of the prune with vault.busy set, like pushVault: a regular save asked for
  // meanwhile waits (vault.again) and runs right after.
  async function withVaultBusy(fn) {
    vault.busy = true;
    try {
      return await fn();
    } finally {
      vault.busy = false;
      if (vault.again) { vault.again = false; scheduleVaultSync(); }
    }
  }
  async function pruneBySnapshot(forget) {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (vault.state !== "ready" || vault.busy || vault.wentBack) return 0;
      if (attempt > 0) {
        // Step 1 again: read the vault (new version). This page's own unsaved edits are merged into
        // what it holds, as after any conflict, so the re-read never loses them.
        const base = vault.known;
        const baseVersion = vault.version;
        const baseEpoch = vault.epoch;
        const read = await withVaultBusy(async () => {
          try { await fetchVault(); } catch { return false; }
          // A vault that went back (reset / an older copy) is not pruned in this pass: this page's
          // secrets are written into it first (the regular save, right after this step).
          if (vaultWentBack(baseVersion, base, baseEpoch)) { noteSeenVault(); vault.again = true; return false; }
          mergeAfterConflict(base);
          noteSeenVault();
          return true;
        });
        if (!read || vault.state !== "ready") return 0;
      }
      const version = vault.version;
      const snap = pmetaCandidates();
      if (!snap.size) return 0;
      const res = await apiFetch("/api/profile-ids");
      if (!res || typeof res !== "object" || Array.isArray(res) || !isIdList(res.active) || !isIdList(res.trashed)) return 0;
      // Two empty lists: an empty engine or a wrong answer; either way nothing goes.
      if (!res.active.length && !res.trashed.length) return 0;
      const known = new Set();
      for (const x of [...res.active, ...res.trashed]) { const id = normId(x); if (id) known.add(id); }
      legacyCache().forEach((s) => { const id = s && typeof s === "object" ? normId(s.id) : ""; if (id) known.add(id); });
      // Synchronous from here up to the write (nothing else of this page runs in between).
      if (vault.state !== "ready" || vault.busy || vault.wentBack) return 0;
      if (vault.version !== version) {
        // This page wrote the vault while the ids were read: same as a 409.
        if (attempt === 0) continue;
        return 0;
      }
      const keys = [];
      const ids = new Set();
      for (const [k, [id, v]] of snap) {
        if (known.has(id) || vault.known.get(k) !== v) continue;
        keys.push(k);
        ids.add(id);
      }
      if (!keys.length) return 0;
      // What a regular save would write now (this page's own changes included), minus the orphans.
      const { next, local, slots, tombs } = nextVaultEntries();
      keys.forEach((k) => { next.delete(k); local.delete(k); slots.delete(k); });
      const outcome = await withVaultBusy(async () => {
        let r;
        try {
          r = await apiFetch("/api/vault", { method: "PUT", json: vaultPutBody(version, next) });
        } catch (e) {
          return e && e.status === 409 ? "conflict" : "fail";
        }
        if (Number.isFinite(Number(r?.version))) vault.version = Number(r.version);
        const prev = vault.known;
        vault.known = next;
        noteVaultRev(r); // as in pushVault
        markVaultSynced(local, slots, tombs, prev);
        // Only now that the vault no longer holds them: those windows' per-window extras go too
        // (forget does not save), and the tombstones their removal leaves here are already done.
        // Orphans are no deletion of this page's own (vault.cleared): windows removed elsewhere.
        if (typeof forget === "function") forget(Array.from(ids));
        trackTombs();
        keys.forEach((k) => { dropTomb(k); vault.localSlots.delete(k); vault.cleared.delete(k); });
        saveExtras(false);
        return "ok";
      });
      if (outcome === "ok") return keys.length;
      if (outcome === "conflict" && attempt === 0) continue;
      return 0;
    }
    return 0;
  }

  async function getProfile(id) {
    return await apiFetch(`/api/profiles/${encodeURIComponent(id)}`);
  }

  // lastOpenedAt (engine 2.1.3+) is read-only: the engine stamps it when a browser really started.
  // A body carrying it is refused on a running window (409), so no profile write sends it, whatever
  // object the caller built the body from (a listed profile, a fetched one, a legacy snapshot). The
  // caller's object is left as it is.
  function writableProfile(payload) {
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return payload;
    const stripLast = hasOwn(payload, "lastOpenedAt");
    const bs = payload.browserSettings;
    const hasDtStr = bs && typeof bs === "object" && !Array.isArray(bs) && hasOwn(bs, "debugTransport") && typeof bs.debugTransport === "string";
    const normDt = hasDtStr ? bs.debugTransport.trim().toLowerCase() : "";
    const needNormDt = hasDtStr && normDt !== bs.debugTransport;
    if (!stripLast && !needNormDt) return payload;
    const out = { ...payload };
    if (stripLast) delete out.lastOpenedAt;
    if (needNormDt) out.browserSettings = { ...bs, debugTransport: normDt };
    return out;
  }

  async function createProfile(payload) {
    return await apiFetch("/api/profiles", { method: "POST", json: writableProfile(payload) });
  }

  // The organisational fields a PUT may change while the window runs (or is being opened / closed):
  // a body with only these goes through on a running window; anything else gets a 409 there.
  const META_FIELDS = Object.freeze(["name", "notes", "tags", "folder"]);
  function isMetaOnlyPatch(obj) {
    if (!obj || typeof obj !== "object") return false;
    const keys = Object.keys(obj).filter((k) => obj[k] !== undefined);
    return keys.length > 0 && keys.every((k) => META_FIELDS.includes(k));
  }
  // A 409 on a profile PUT: a full update means the window is running, starting or busy; a
  // metadata-only one that another change of the same window is still in progress. One Chinese
  // message each for every caller (status 409 stays; the engine's own text is kept on
  // engineMessage; runLocked says which case it was).
  const PROFILE_RUN_LOCK_MSG = "窗口运行中，请先关闭窗口";
  const PROFILE_BUSY_MSG = "窗口正在进行其他操作，请稍后再试";
  async function updateProfile(id, payloadIn) {
    const payload = writableProfile(payloadIn);
    try {
      return await apiFetch(`/api/profiles/${encodeURIComponent(id)}`, { method: "PUT", json: payload });
    } catch (e) {
      if (e && e.status === 409) {
        const meta = isMetaOnlyPatch(payload);
        e.engineMessage = e.message;
        e.message = meta ? PROFILE_BUSY_MSG : PROFILE_RUN_LOCK_MSG;
        e.runLocked = !meta;
      }
      throw e;
    }
  }

  // Quick patches of one profile run one after another: each GET sees the previous PUT, so two quick
  // edits in flight for one window (tag + tag, note + tag, rename + tag) never overwrite each other.
  // `patch` is an object, or (additive) a function of the fresh profile returning the object, e.g.
  // to toggle one tag on the current set instead of writing a set computed from stale list data.
  const quickPatchChains = new Map();
  function metaBody(patch) {
    const out = {};
    META_FIELDS.forEach((k) => { if (patch[k] !== undefined) out[k] = patch[k]; });
    return out;
  }
  function patchProfileQuick(id, patch) {
    const key = String(id);
    const prev = quickPatchChains.get(key) || Promise.resolve();
    const run = prev.then(() => patchProfileQuickNow(id, patch));
    const tail = run.catch(() => {});
    quickPatchChains.set(key, tail);
    tail.then(() => { if (quickPatchChains.get(key) === tail) quickPatchChains.delete(key); });
    return run;
  }

  // A metadata-only patch (name / notes / tags / folder) is sent as just those fields: the engine keeps
  // everything else as stored (same result as the full body on a stopped window, checked live), and
  // it is the one write a running / starting / stopping window accepts. Any other patch sends the
  // whole profile merged with it, as before (refused with a 409 while the window runs).
  async function patchProfileQuickNow(id, patchArg) {
    if (typeof patchArg !== "function" && isMetaOnlyPatch(patchArg)) {
      return await updateProfile(id, metaBody(patchArg));
    }
    const full = await getProfile(id);
    const patch = typeof patchArg === "function" ? (patchArg(full) || {}) : (patchArg || {});
    if (isMetaOnlyPatch(patch)) return await updateProfile(id, metaBody(patch));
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

  // Old engines only (no /api/trash): a config snapshot, then the permanent DELETE. Nothing is
  // deleted when the snapshot cannot be read. No cap: every snapshot is kept.
  async function legacyMoveToRecycle(id) {
    let snapshot = null;
    try {
      snapshot = await getProfile(id);
    } catch (e) {
      const err = new Error(`无法获取配置快照，已中止删除以防止无法恢复：${e.message || e}`);
      err.status = e.status;
      throw err;
    }
    if (!snapshot || typeof snapshot !== "object" || !snapshot.id) {
      throw new Error("配置快照无效，已中止删除以防止无法恢复");
    }
    const res = await apiFetch(`/api/profiles/${encodeURIComponent(id)}`, { method: "DELETE" });
    const snap = { ...snapshot, id: normId(snapshot.id), deletedAt: new Date().toISOString() };
    delete snap.status;
    legacyCache().unshift(snap);
    saveExtras();
    return { ok: true, trashed: true, legacy: true, id: snap.id, deletedAt: snap.deletedAt, cleanupPending: Boolean(res && res.cleanupPending) };
  }

  // Delete = move to the engine's recycle bin (the window keeps its data). Throws on any failure
  // (409: the window is running / starting / busy; 404: gone), so nothing is lost.
  async function moveToRecycle(id) {
    if ((await trashModeForDelete()) === "legacy") return legacyMoveToRecycle(id);
    const res = await apiFetch(`/api/profiles/${encodeURIComponent(id)}/trash`, { method: "POST" });
    trash.fetchedAt = 0;
    return { ok: true, trashed: true, id: normId(res?.id || id), deletedAt: typeof res?.deletedAt === "string" ? res.deletedAt : "" };
  }

  // One result per id: { id, ok, status, error, cleanupPending }. A request that fails as a whole
  // marks each of its ids failed with that status.
  function perIdResults(ids, raw, okKey) {
    const byId = new Map();
    (Array.isArray(raw) ? raw : []).forEach((r) => {
      if (r && typeof r === "object" && typeof r.id === "string") byId.set(normId(r.id), r);
    });
    return ids.map((id) => {
      const r = byId.get(normId(id));
      if (!r) return { id, ok: false, status: 0, error: "引擎未返回该窗口的处理结果" };
      return { id, ok: r[okKey] === true, status: Number(r.status) || 0, error: typeof r.error === "string" ? r.error : "" };
    });
  }

  async function moveManyToRecycle(idsIn) {
    const ids = Array.from(new Set((Array.isArray(idsIn) ? idsIn : []).map(String).filter(Boolean)));
    const out = [];
    if ((await trashModeForDelete()) === "legacy") {
      for (const id of ids) {
        try {
          const r = await legacyMoveToRecycle(id);
          out.push({ id, ok: true, status: 200, error: "", legacy: true, cleanupPending: r.cleanupPending });
        } catch (e) {
          out.push({ id, ok: false, status: e.status || 0, error: e.message || String(e) });
        }
      }
      return { results: out };
    }
    for (let i = 0; i < ids.length; i += 1000) {
      const chunk = ids.slice(i, i + 1000);
      try {
        const res = await apiFetch("/api/profiles/trash", { method: "POST", json: { ids: chunk } });
        out.push(...perIdResults(chunk, res?.results, "trashed"));
      } catch (e) {
        chunk.forEach((id) => out.push({ id, ok: false, status: e.status || 0, error: e.message || String(e) }));
      }
    }
    trash.fetchedAt = 0;
    return { results: out };
  }

  const restoringRecycleIds = new Set();

  async function legacyRestore(id) {
    const key = normId(id);
    const idx = legacyIndex(key);
    if (idx < 0) throw new Error("回收站中未找到该快照");
    let item = legacyCache()[idx];
    // The snapshot's proxy password lives in the vault: while it is not loaded the window would be
    // re-created without it, so the restore waits for the vault and otherwise keeps the snapshot.
    const px = item.proxy && typeof item.proxy === "object" ? item.proxy : null;
    const hasProxy = px && String(px.scheme || "none").toLowerCase() !== "none" && String(px.host || "").trim();
    if (hasProxy && !px.password && secretPending("snap", key, "password")) {
      await ensureVault();
      const again = legacyIndex(key);
      if (again < 0) throw new Error("回收站中未找到该快照");
      item = legacyCache()[again];
      if (secretPending("snap", key, "password")) {
        const err = new Error("加密存储不可用，暂时无法读取快照的代理密码，已保留快照，请稍后重试");
        err.status = 503;
        throw err;
      }
    }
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
    // Only splice & persist AFTER createProfile succeeds so failed restores never lose snapshots!
    const created = await createProfile(payload);
    const cache = legacyCache();
    const curIdx = cache.findIndex((x) => x && normId(x.id) === key);
    if (curIdx >= 0) {
      cache.splice(curIdx, 1);
      saveExtras();
    }
    return created;
  }

  // Restore: the engine's bin gives the window back as it was (same id, cookies, cache); a legacy
  // snapshot is re-created from its config. Throws on failure; the item then stays in the bin.
  async function restoreFromRecycle(id) {
    const key = normId(id);
    if (!key) throw new Error("回收站中未找到该窗口");
    if (restoringRecycleIds.has(key)) {
      throw new Error("该窗口正在恢复中，请勿重复操作");
    }
    restoringRecycleIds.add(key);
    try {
      if (legacyIndex(key) >= 0) return await legacyRestore(key);
      if ((await ensureTrashMode()) === "legacy") throw new Error("回收站中未找到该快照");
      const res = await apiFetch(`/api/trash/${encodeURIComponent(key)}/restore`, { method: "POST" });
      trash.fetchedAt = 0;
      trash.ids.delete(key);
      trash.items = trash.items.filter((x) => x.id !== key);
      return res && typeof res.profile === "object" && res.profile ? res.profile : { id: key, restored: true };
    } finally {
      restoringRecycleIds.delete(key);
    }
  }

  async function restoreManyFromRecycle(idsIn) {
    const ids = Array.from(new Set((Array.isArray(idsIn) ? idsIn : []).map(normId).filter(Boolean)));
    const out = [];
    const legacyIds = ids.filter((id) => legacyIndex(id) >= 0);
    const serverIds = ids.filter((id) => !legacyIds.includes(id));
    for (const id of legacyIds) {
      try { await legacyRestore(id); out.push({ id, ok: true, status: 200, error: "" }); }
      catch (e) { out.push({ id, ok: false, status: e.status || 0, error: e.message || String(e) }); }
    }
    if (serverIds.length) {
      let mode = trash.mode;
      try { mode = await ensureTrashMode(); } catch {}
      if (mode === "legacy") {
        serverIds.forEach((id) => out.push({ id, ok: false, status: 404, error: "回收站中未找到该快照" }));
      } else {
        for (let i = 0; i < serverIds.length; i += 1000) {
          const chunk = serverIds.slice(i, i + 1000);
          try {
            const res = await apiFetch("/api/trash/restore", { method: "POST", json: { ids: chunk } });
            out.push(...perIdResults(chunk, res?.results, "restored"));
          } catch (e) {
            chunk.forEach((id) => out.push({ id, ok: false, status: e.status || 0, error: e.message || String(e) }));
          }
        }
        trash.fetchedAt = 0;
      }
    }
    return { results: out };
  }

  // Permanent delete of one item: { ok, purged, cleanupPending } (cleanupPending: some files of the
  // window directory could not be removed yet; the engine finishes later).
  async function purgeFromRecycle(id) {
    const key = normId(id);
    const idx = legacyIndex(key);
    if (idx >= 0) {
      legacyCache().splice(idx, 1);
      saveExtras();
      return { ok: true, purged: true, legacy: true, cleanupPending: false };
    }
    if ((await ensureTrashMode()) === "legacy") throw new Error("回收站中未找到该快照");
    const res = await apiFetch(`/api/trash/${encodeURIComponent(key)}`, { method: "DELETE" });
    trash.fetchedAt = 0;
    trash.ids.delete(key);
    trash.items = trash.items.filter((x) => x.id !== key);
    return { ok: true, purged: true, cleanupPending: Boolean(res && res.cleanupPending) };
  }

  // Empties the bin, or (olderThanDays = N) only what was deleted N or more days ago. Legacy
  // snapshots follow the same rule by their deletedAt. { ok, purged, cleanupPending }.
  async function emptyRecycleBin(olderThanDays = null) {
    const days = olderThanDays === null || olderThanDays === undefined || olderThanDays === ""
      ? null
      : Math.max(0, Math.floor(Number(olderThanDays)) || 0);
    let purged = 0;
    let cleanupPending = false;
    if ((await ensureTrashMode()) === "server") {
      const res = await apiFetch(days === null ? "/api/trash" : `/api/trash?olderThanDays=${days}`, { method: "DELETE" });
      purged += Number(res?.purged) || 0;
      cleanupPending = Boolean(res?.cleanupPending);
      trash.fetchedAt = 0;
      if (days === null) { trash.items = []; trash.ids = new Set(); }
    }
    const cache = legacyCache();
    const cutoff = days === null ? Infinity : Date.now() - days * 86400000;
    const keep = cache.filter((s) => {
      if (!s || days === null) return false;
      if (trash.ids.has(normId(s.id))) return true; // shadowed by the engine's copy: not listed, not judged
      const t = Date.parse(typeof s.deletedAt === "string" ? s.deletedAt : "");
      return !(Number.isFinite(t) && t <= cutoff);
    });
    if (keep.length !== cache.length) {
      purged += cache.length - keep.length;
      extras.liveRecycleCache = keep;
      saveExtras();
    }
    return { ok: true, purged, cleanupPending };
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

  // 刷新代理 IP (engine 2.1.3+, health.proxyRefresh): the engine calls the provider's rotation URL
  // itself (one GET, 20 s, up to 3 redirects), waits settleMs and tests the new exit; a valid request
  // always answers 200 { ok, refresh, test, testSkipped, profileId, running, starting }, an invalid
  // one 4xx/5xx { error, code } (err.status / err.data, as every apiFetch error). The worst case is
  // about 65 s, so this POST gets its own 90 s deadline (writes otherwise have none) and a hung
  // engine ends as err.timeout. The body carries only the known fields: the rotation URL (a vault
  // secret: sent here and nowhere else, never logged or kept), and either a proxy (the same shape as
  // test-proxy, for a pool entry or a drawer's unsaved edits) or a window id (the engine tests that
  // window's saved proxy). An engine with proxyRefreshSystemProxy (2.1.4+) also gets the route the
  // user chose (extras.refreshRoute: "auto" = through the system proxy when one is on, "direct");
  // an older one always calls directly, so its requests stay exactly as they were.
  // Which of the two answers is asked right before the body is built (one health read): the flags
  // otherwise follow the list refresh, up to 5 s late, and a refresh right after a swap to an engine
  // with the flag would leave out the 直连 chosen (that engine's default is the system proxy). A
  // failed read keeps what was known.
  const REFRESH_PROXY_TIMEOUT_MS = 90000;
  async function refreshProxy({ refreshUrl, proxy = null, profileId = "" } = {}) {
    try { await getHealth(); } catch {}
    const body = { refreshUrl: String(refreshUrl || "").trim() };
    if (proxy && typeof proxy === "object") {
      body.proxy = {
        scheme: String(proxy.scheme || "none"),
        host: String(proxy.host || "").trim(),
        port: Number(proxy.port) || 0,
        username: String(proxy.username || ""),
        password: String(proxy.password || ""),
      };
    } else if (profileId) {
      body.profileId = String(profileId);
    }
    if (engineCap("proxyRefreshSystemProxy")) body.route = extras.refreshRoute === "direct" ? "direct" : "auto";
    const ctl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; ctl.abort(); }, REFRESH_PROXY_TIMEOUT_MS);
    try {
      return await apiFetch("/api/tools/refresh-proxy", { method: "POST", json: body, signal: ctl.signal });
    } catch (e) {
      if (timedOut) {
        const err = new Error(`引擎 ${REFRESH_PROXY_TIMEOUT_MS / 1000} 秒内无响应`);
        err.timeout = true;
        throw err;
      }
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  // The system proxy a refresh with route "auto" follows right now (engines with
  // proxyRefreshSystemProxy): { source: env|registry|none, enabled, server: "host:port" | null, pac,
  // supported, bypass }, read fresh by the engine on every call.
  async function getSystemProxy() {
    return await apiFetch("/api/tools/system-proxy");
  }

  // Modular Online Updater (engine 2.2.0+, health.updater): talks to /api/update/* directly.
  // The optional Bearer token is strictly transient inside saveUpdateConfig: never cached in
  // memory, never written to localStorage, never logged, and scrubbed if an error echoes it.
  const UPDATE_CHECK_TIMEOUT_MS = 45000;
  function scrubUpdateSecret(text, secret) {
    let s = typeof text === "string" ? text : String(text || "");
    if (secret && typeof secret === "string" && secret.length >= 4 && s.includes(secret)) {
      s = s.split(secret).join("[REDACTED]");
    }
    return s.replace(/Bearer\s+\S+/gi, "Bearer [REDACTED]");
  }
  function sanitizeUpdateConfigResp(res) {
    if (!res || typeof res !== "object" || Array.isArray(res)) return res;
    if (!hasOwn(res, "token")) return res;
    const clean = { ...res };
    delete clean.token;
    return clean;
  }
  async function getUpdateConfig() {
    return sanitizeUpdateConfigResp(await apiFetch("/api/update/config"));
  }
  async function saveUpdateConfig(patch = {}) {
    const p = patch && typeof patch === "object" ? patch : {};
    const body = {};
    let sentToken = "";
    if (hasOwn(p, "manifestUrl")) body.manifestUrl = String(p.manifestUrl ?? "").trim();
    if (hasOwn(p, "route")) body.route = p.route === "direct" ? "direct" : "auto";
    if (hasOwn(p, "publicKey")) body.publicKey = String(p.publicKey ?? "").trim();
    if (hasOwn(p, "allowHttp")) body.allowHttp = Boolean(p.allowHttp);
    if (hasOwn(p, "autoCheck")) body.autoCheck = Boolean(p.autoCheck);
    if (hasOwn(p, "token") && p.token !== undefined) {
      if (p.token === null) {
        body.token = null;
      } else {
        sentToken = String(p.token);
        body.token = sentToken;
      }
    }
    try {
      return sanitizeUpdateConfigResp(await apiFetch("/api/update/config", { method: "PUT", json: body }));
    } catch (e) {
      if (e && typeof e === "object") {
        if (typeof e.message === "string") e.message = scrubUpdateSecret(e.message, sentToken);
        if (e.data && typeof e.data === "object" && !Array.isArray(e.data)) {
          const cleanData = { ...e.data };
          delete cleanData.token;
          if (typeof cleanData.error === "string") cleanData.error = scrubUpdateSecret(cleanData.error, sentToken);
          e.data = cleanData;
        } else if (typeof e.data === "string") {
          e.data = scrubUpdateSecret(e.data, sentToken);
        }
      }
      throw e;
    } finally {
      if (hasOwn(body, "token")) body.token = "";
      sentToken = "";
    }
  }
  async function checkUpdates(opts = {}) {
    const o = opts && typeof opts === "object" ? opts : {};
    const body = {};
    if (o.route === "auto" || o.route === "direct") body.route = o.route;
    if (o.signal) {
      return await apiFetch("/api/update/check", { method: "POST", json: body, signal: o.signal });
    }
    const timeoutMs = Number(o.timeoutMs) > 0 ? Number(o.timeoutMs) : UPDATE_CHECK_TIMEOUT_MS;
    const ctl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; ctl.abort(); }, timeoutMs);
    try {
      return await apiFetch("/api/update/check", { method: "POST", json: body, signal: ctl.signal });
    } catch (e) {
      if (timedOut) {
        const err = new Error(`检查更新超时（${Math.round(timeoutMs / 1000)} 秒内无响应）`);
        err.timeout = true;
        err.data = { ok: false, code: "timeout", error: err.message };
        throw err;
      }
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }
  async function applyUpdate(component, expectedSha256, opts = {}) {
    const body = { component: String(component || "").trim() };
    if (typeof expectedSha256 === "string" && expectedSha256.trim()) {
      body.expectedSha256 = expectedSha256.trim().toLowerCase();
    }
    if (opts && typeof opts === "object" && (opts.route === "auto" || opts.route === "direct")) {
      body.route = opts.route;
    }
    return await apiFetch("/api/update/apply", { method: "POST", json: body });
  }
  async function getUpdateStatus(opts = {}) {
    const fetchOpts = opts && Number(opts.timeoutMs) > 0 ? { timeoutMs: Number(opts.timeoutMs) } : {};
    return await apiFetch("/api/update/status", fetchOpts);
  }
  async function cancelUpdate(jobId) {
    const body = typeof jobId === "string" && jobId.trim() ? { jobId: jobId.trim() } : {};
    return await apiFetch("/api/update/cancel", { method: "POST", json: body });
  }
  async function rollbackUpdate(component) {
    return await apiFetch("/api/update/rollback", { method: "POST", json: { component: String(component || "").trim() } });
  }
  async function restartForUpdate() {
    return await apiFetch("/api/update/restart", { method: "POST", json: {} });
  }

  // One-click Win32 window arrangement & focus (engine v2.3.0+, health.windowArrange).
  async function listMonitors() {
    return await apiFetch("/api/windows/monitors");
  }
  async function listWindows() {
    return await apiFetch("/api/windows");
  }
  async function arrangeWindows(opts = {}) {
    const o = opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {};
    const body = {};
    if (Array.isArray(o.profileIds)) {
      body.profileIds = Array.from(new Set(o.profileIds.map(normId).filter(Boolean))).slice(0, 256);
    }
    if (typeof o.layout === "string" && VALID_ARRANGE_LAYOUTS.has(o.layout)) body.layout = o.layout;
    if (hasOwn(o, "cols")) body.cols = o.cols === null || o.cols === "" ? null : clampInt(o.cols, 1, 16, null);
    if (hasOwn(o, "rows")) body.rows = o.rows === null || o.rows === "" ? null : clampInt(o.rows, 1, 16, null);
    if (hasOwn(o, "gap")) body.gap = clampInt(o.gap, 0, 64, DEFAULT_SYNC_ARRANGE.gap);
    if (hasOwn(o, "padding")) body.padding = clampInt(o.padding, 0, 200, DEFAULT_SYNC_ARRANGE.padding);
    if (hasOwn(o, "monitorIndex")) body.monitorIndex = clampInt(o.monitorIndex, 0, 64, 0);
    if (o.monitorMode === "active" || o.monitorMode === "index") body.monitorMode = o.monitorMode;
    if (hasOwn(o, "fillLastRow")) body.fillLastRow = Boolean(o.fillLastRow);
    if (hasOwn(o, "restoreMinimized")) body.restoreMinimized = Boolean(o.restoreMinimized);
    if (hasOwn(o, "bringToFront")) body.bringToFront = Boolean(o.bringToFront);
    if (hasOwn(o, "compensateDwmBorder")) body.compensateDwmBorder = Boolean(o.compensateDwmBorder);
    if (hasOwn(o, "includeSecondary")) body.includeSecondary = Boolean(o.includeSecondary);
    if (hasOwn(o, "cascadeOffsetX")) body.cascadeOffsetX = clampInt(o.cascadeOffsetX, 12, 120, 36);
    if (hasOwn(o, "cascadeOffsetY")) body.cascadeOffsetY = clampInt(o.cascadeOffsetY, 12, 120, 36);
    return await apiFetch("/api/windows/arrange", { method: "POST", json: body });
  }
  async function focusWindow(id) {
    const cleanId = normId(id);
    if (!cleanId) throw new Error("缺少窗口 ID");
    return await apiFetch(`/api/windows/${encodeURIComponent(cleanId)}/focus`, { method: "POST", json: {} });
  }

  // Multi-window mouse/keyboard/navigation synchronizer (engine v2.3.0+, health.windowSync).
  async function getSyncStatus(opts = {}) {
    const fetchOpts = opts && Number(opts.timeoutMs) > 0 ? { timeoutMs: Number(opts.timeoutMs) } : {};
    return await apiFetch("/api/sync/status", fetchOpts);
  }
  async function startSync(opts = {}) {
    const o = opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {};
    const masterId = normId(o.masterId);
    if (!masterId) throw new Error("请先指定主控窗口");
    const slaveIds = Array.from(new Set(
      (Array.isArray(o.slaveIds) ? o.slaveIds : []).map(normId).filter((x) => x && x !== masterId)
    )).slice(0, 64);
    const body = { masterId, slaveIds };
    if (typeof o.captureHooks === "boolean") body.captureHooks = o.captureHooks;
    if (o.options && typeof o.options === "object") body.options = sanitizeSyncOptions(o.options);
    return await apiFetch("/api/sync/start", { method: "POST", json: body });
  }
  async function stopSync() {
    return await apiFetch("/api/sync/stop", { method: "POST", json: {} });
  }
  async function pauseSync(paused) {
    const body = paused === undefined ? {} : { paused: Boolean(paused) };
    return await apiFetch("/api/sync/pause", { method: "POST", json: body });
  }
  function sanitizeSyncOptionsPatch(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
    const out = {};
    for (const bk of ["mouseClick", "mouseMove", "mouseWheel", "keyboard", "navigation"]) {
      if (hasOwn(raw, bk) && raw[bk] !== undefined) out[bk] = Boolean(raw[bk]);
    }
    if (hasOwn(raw, "jitterDelayMs") && raw.jitterDelayMs !== undefined) out.jitterDelayMs = clampInt(raw.jitterDelayMs, 0, 500, DEFAULT_SYNC_OPTIONS.jitterDelayMs);
    if (hasOwn(raw, "jitterPx") && raw.jitterPx !== undefined) out.jitterPx = clampInt(raw.jitterPx, 0, 12, DEFAULT_SYNC_OPTIONS.jitterPx);
    if (hasOwn(raw, "moveThrottleMs") && raw.moveThrottleMs !== undefined) out.moveThrottleMs = clampInt(raw.moveThrottleMs, 16, 200, DEFAULT_SYNC_OPTIONS.moveThrottleMs);
    return out;
  }
  async function updateSyncOptions(patch = {}) {
    const p = patch && typeof patch === "object" && !Array.isArray(patch) ? patch : {};
    const body = {};
    if (p.options && typeof p.options === "object") body.options = sanitizeSyncOptionsPatch(p.options);
    if (Array.isArray(p.slaveIds)) {
      body.slaveIds = Array.from(new Set(p.slaveIds.map(normId).filter(Boolean))).slice(0, 64);
    }
    return await apiFetch("/api/sync/options", { method: "PATCH", json: body });
  }
  async function dispatchSyncEvent(ev = {}) {
    const body = ev && typeof ev === "object" && !Array.isArray(ev) ? ev : {};
    return await apiFetch("/api/sync/dispatch", { method: "POST", json: body });
  }
  const SYNC_BROADCAST_MAX_PROFILES = 65; // MAX_SLAVES (64) + master (1)
  async function broadcastSyncText(opts = {}) {
    const o = opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {};
    const body = { text: typeof o.text === "string" ? o.text : String(o.text ?? "") };
    if (Array.isArray(o.profileIds)) {
      body.profileIds = Array.from(new Set(o.profileIds.map(normId).filter(Boolean))).slice(0, SYNC_BROADCAST_MAX_PROFILES);
    }
    if (typeof o.includeMaster === "boolean") body.includeMaster = o.includeMaster;
    return await apiFetch("/api/sync/text", { method: "POST", json: body });
  }
  async function broadcastSyncNavigate(opts = {}) {
    const o = opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {};
    const body = { url: String(o.url ?? "").trim() };
    if (Array.isArray(o.profileIds)) {
      body.profileIds = Array.from(new Set(o.profileIds.map(normId).filter(Boolean))).slice(0, SYNC_BROADCAST_MAX_PROFILES);
    }
    if (typeof o.includeMaster === "boolean") body.includeMaster = o.includeMaster;
    return await apiFetch("/api/sync/navigate", { method: "POST", json: body });
  }
  async function broadcastSyncTab(opts = {}) {
    const o = opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {};
    const body = { action: String(o.action ?? "").trim() };
    if (typeof o.url === "string" && o.url.trim()) body.url = o.url.trim();
    if (hasOwn(o, "index") && o.index !== null && o.index !== undefined) body.index = clampInt(o.index, 0, 512, 0);
    if (typeof o.ignoreCache === "boolean") body.ignoreCache = o.ignoreCache;
    if (Array.isArray(o.profileIds)) {
      body.profileIds = Array.from(new Set(o.profileIds.map(normId).filter(Boolean))).slice(0, SYNC_BROADCAST_MAX_PROFILES);
    }
    if (typeof o.includeMaster === "boolean") body.includeMaster = o.includeMaster;
    return await apiFetch("/api/sync/tab", { method: "POST", json: body });
  }

  // Built-in local Script Runner (engine v2.4.0+, health.scriptRunner & health.scriptRunnerEnabled).
  // All routes require X-Kameleo-Token and fail closed (403 script_runner_disabled_remote) on
  // non-loopback binds unless --allow-remote-scripts / KAMELEO_ALLOW_REMOTE_SCRIPTS=1 is set.
  const SCRIPT_MAX_TARGETS = 64;
  const trimId = (v) => (typeof v === "string" ? v.trim() : "");
  async function getScriptRuntimes(opts = {}) {
    const fetchOpts = opts && Number(opts.timeoutMs) > 0 ? { timeoutMs: Number(opts.timeoutMs) } : {};
    return await apiFetch("/api/scripts/runtimes", fetchOpts);
  }
  async function getScriptTemplates() {
    return await apiFetch("/api/scripts/templates");
  }
  async function listScripts() {
    return await apiFetch("/api/scripts");
  }
  async function getScript(id) {
    const cleanId = trimId(id);
    if (!cleanId) throw new Error("缺少脚本 ID");
    return await apiFetch(`/api/scripts/${encodeURIComponent(cleanId)}`);
  }
  async function createScript(doc = {}) {
    const d = doc && typeof doc === "object" && !Array.isArray(doc) ? doc : {};
    const body = {
      name: String(d.name ?? "").trim(),
      language: String(d.language ?? "python").trim().toLowerCase(),
      description: hasOwn(d, "description") ? String(d.description ?? "") : "",
      code: typeof d.code === "string" ? d.code : String(d.code ?? ""),
    };
    if (hasOwn(d, "timeoutSecs") && d.timeoutSecs !== undefined && d.timeoutSecs !== null && d.timeoutSecs !== "") {
      body.timeoutSecs = clampInt(d.timeoutSecs, 1, 3600, 300);
    }
    if (hasOwn(d, "concurrency") && d.concurrency !== undefined && d.concurrency !== null && d.concurrency !== "") {
      body.concurrency = clampInt(d.concurrency, 1, 16, 1);
    }
    return await apiFetch("/api/scripts", { method: "POST", json: body });
  }
  async function updateScript(id, patch = {}) {
    const cleanId = trimId(id);
    if (!cleanId) throw new Error("缺少脚本 ID");
    const p = patch && typeof patch === "object" && !Array.isArray(patch) ? patch : {};
    const body = {};
    if (hasOwn(p, "name") && p.name !== undefined) body.name = String(p.name ?? "").trim();
    if (hasOwn(p, "language") && p.language !== undefined) body.language = String(p.language ?? "").trim().toLowerCase();
    if (hasOwn(p, "description") && p.description !== undefined) body.description = String(p.description ?? "");
    if (hasOwn(p, "code") && p.code !== undefined) body.code = typeof p.code === "string" ? p.code : String(p.code ?? "");
    if (hasOwn(p, "timeoutSecs") && p.timeoutSecs !== undefined && p.timeoutSecs !== null && p.timeoutSecs !== "") {
      body.timeoutSecs = clampInt(p.timeoutSecs, 1, 3600, 300);
    }
    if (hasOwn(p, "concurrency") && p.concurrency !== undefined && p.concurrency !== null && p.concurrency !== "") {
      body.concurrency = clampInt(p.concurrency, 1, 16, 1);
    }
    return await apiFetch(`/api/scripts/${encodeURIComponent(cleanId)}`, { method: "PUT", json: body });
  }
  async function deleteScript(id) {
    const cleanId = trimId(id);
    if (!cleanId) throw new Error("缺少脚本 ID");
    return await apiFetch(`/api/scripts/${encodeURIComponent(cleanId)}`, { method: "DELETE" });
  }
  async function runScript(id, opts = {}) {
    const cleanId = trimId(id);
    if (!cleanId) throw new Error("缺少脚本 ID");
    const o = opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {};
    const profileIds = Array.from(new Set(
      (Array.isArray(o.profileIds) ? o.profileIds : []).map(trimId).filter(Boolean)
    )).slice(0, SCRIPT_MAX_TARGETS);
    if (!profileIds.length) throw new Error("请先选择至少一个运行中的窗口");
    const body = { profileIds };
    if (hasOwn(o, "concurrency") && o.concurrency !== undefined && o.concurrency !== null && o.concurrency !== "") {
      body.concurrency = clampInt(o.concurrency, 1, 16, 1);
    }
    if (hasOwn(o, "timeoutSecs") && o.timeoutSecs !== undefined && o.timeoutSecs !== null && o.timeoutSecs !== "") {
      body.timeoutSecs = clampInt(o.timeoutSecs, 1, 3600, 300);
    }
    return await apiFetch(`/api/scripts/${encodeURIComponent(cleanId)}/run`, { method: "POST", json: body });
  }
  async function listScriptRuns(opts = {}) {
    const fetchOpts = opts && Number(opts.timeoutMs) > 0 ? { timeoutMs: Number(opts.timeoutMs) } : {};
    return await apiFetch("/api/scripts/runs", fetchOpts);
  }
  async function getScriptRun(runId, since, opts = {}) {
    const cleanId = trimId(runId);
    if (!cleanId) throw new Error("缺少运行记录 ID");
    const optObj = (since && typeof since === "object" && !Array.isArray(since))
      ? since
      : (opts && typeof opts === "object" && !Array.isArray(opts) ? opts : {});
    const rawSince = (since && typeof since === "object" && !Array.isArray(since)) ? since.since : since;
    const params = new URLSearchParams();
    if (rawSince !== undefined && rawSince !== null && rawSince !== "") {
      const sNum = Number(rawSince);
      params.set("since", String(Number.isFinite(sNum) && sNum > 0 ? Math.floor(sNum) : 0));
    }
    if (typeof optObj.profileId === "string" && optObj.profileId.trim()) {
      params.set("profileId", optObj.profileId.trim());
    }
    if (hasOwn(optObj, "limit") && optObj.limit !== undefined && optObj.limit !== null && optObj.limit !== "") {
      params.set("limit", String(clampInt(optObj.limit, 1, 2000, 500)));
    }
    const qs = params.toString();
    const fetchOpts = Number(optObj.timeoutMs) > 0 ? { timeoutMs: Number(optObj.timeoutMs) } : {};
    return await apiFetch(`/api/scripts/runs/${encodeURIComponent(cleanId)}${qs ? `?${qs}` : ""}`, fetchOpts);
  }
  async function stopScriptRun(runId) {
    const cleanId = trimId(runId);
    if (!cleanId) throw new Error("缺少运行记录 ID");
    return await apiFetch(`/api/scripts/runs/${encodeURIComponent(cleanId)}/stop`, { method: "POST", json: {} });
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
    engineCap,
    listKernels,
    installKernel,
    deleteKernel,
    listProfiles,
    getProfile,
    createProfile,
    updateProfile,
    patchProfileQuick,
    moveToRecycle,
    moveManyToRecycle,
    restoreFromRecycle,
    restoreManyFromRecycle,
    purgeFromRecycle,
    emptyRecycleBin,
    getTrashMode,
    refreshTrashMode,
    getVaultState,
    initVault,
    ensureVault,
    getUiStateStatus,
    initUiState,
    flushUiState,
    remoteUiStateCopy,
    listMonitors,
    listWindows,
    arrangeWindows,
    focusWindow,
    getSyncStatus,
    startSync,
    stopSync,
    pauseSync,
    updateSyncOptions,
    dispatchSyncEvent,
    broadcastSyncText,
    broadcastSyncNavigate,
    broadcastSyncTab,
    listScripts,
    getScript,
    createScript,
    updateScript,
    deleteScript,
    getScriptTemplates,
    getScriptRuntimes,
    runScript,
    listScriptRuns,
    getScriptRun,
    stopScriptRun,
    pruneOrphanWindowSecrets,
    secretPending,
    quickProxyPending,
    quickRefreshPending,
    quickProxyLost,
    quickProxyHadPassword,
    splitProxyPassword,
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
    refreshProxy,
    getSystemProxy,
    getUpdateConfig,
    saveUpdateConfig,
    checkUpdates,
    applyUpdate,
    getUpdateStatus,
    cancelUpdate,
    rollbackUpdate,
    restartForUpdate,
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
      // localStorage holds no secrets: the ones known in memory / from the vault are put back.
      const mem = collectSecrets(extras);
      extras = loadExtras();
      if (loadedMarks) loadedMarks.forEach((k) => vault.marks.add(k));
      // A stored tombstone that is new here comes with its fingerprint; one held here already stays as it is.
      loadedTombs.forEach((k) => {
        if (vault.prune.has(k)) return;
        vault.prune.add(k);
        if (loadedTombFp.has(k)) vault.tombFp.set(k, loadedTombFp.get(k));
      });
      applySecrets(extras, mem);
      // After the tombstones above (a URL removed by a page sharing this localStorage stays removed).
      adoptWindowRefreshUrls(extras);
      applySecrets(extras, vault.known);
      noteSeenMap(mem);
      noteSeenMap(collectSecrets(extras));
      return extras;
    },
    saveExtras,
  };
})();
