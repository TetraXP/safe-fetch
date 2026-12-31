// URL validation and the HTTP connection resolve independently. Enforce egress policy separately.
export const defaults = Object.freeze({
  maxRedirects: 3,
  maxBytes: 1.5 * 1024 * 1024,
  timeoutMs: 8000,
  maxUrlLength: 2048,
  dohUrl: "https://cloudflare-dns.com/dns-query",
});

const MESSAGES = {
  invalid_url: "That address cannot be fetched: use a plain http or https address with a public site name.",
  blocked_host: "The hostname is blocked.",
  dns_failed: "DNS lookup failed.",
  private_address: "The hostname resolved to a blocked IP address.",
  too_many_redirects: "The request exceeded maxRedirects.",
  bad_redirect: "The redirect target is missing or invalid.",
  http_status: "Unexpected HTTP status.",
  wrong_content_type: "The response Content-Type is missing or not allowed.",
  timeout: "The request exceeded timeoutMs.",
  aborted: "The request was cancelled.",
  network: "Network request failed.",
  bad_option: "Invalid request option.",
};

export class SafeFetchError extends Error {
  // Callers branch on code. Keep remote response text out of error messages.
  constructor(code, reason = "", extra = {}) {
    super(code === "bad_option" && extra.need
      ? `The ${reason} option is not valid: ${extra.need}.`
      : `${MESSAGES[code] || code}${reason ? ` (${reason})` : ""}`);
    this.name = "SafeFetchError";
    this.code = code;
    this.reason = reason;
    if (extra.status !== undefined) this.status = extra.status;
  }
}

// Match exact hostnames and subdomains. Callers may add suffixes with blockHosts.
export const BLOCKED_SUFFIXES = Object.freeze([
  "localhost", "local", "internal", "arpa", "lan", "home", "corp", "intranet", "private", "localdomain",
  "test", "example", "invalid", "onion", "alt",
  "nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me", "vcap.me", "traefik.me", "1u.ms",
]);
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

const badOption = (name, need) => new SafeFetchError("bad_option", name, { need });

export function normalizeBlockHosts(list) {
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list)) throw badOption("blockHosts", "give a list of site names, such as [\"corp-tools.io\"]");
  return list.map((entry) => {
    const bad = () => badOption("blockHosts", "each entry must be a site name such as \"corp-tools.io\"");
    if (typeof entry !== "string") throw bad();
    const t = entry.trim().replace(/^\*\./, "").replace(/^\./, "");
    if (!t) throw bad();
    let u;
    try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `http://${t}`); } catch { throw bad(); }
    if (u.username || u.password) throw bad();
    const h = u.hostname.replace(/\.$/, "");
    if (!h || h.includes(":") || h.includes("..")) throw bad();
    return h;
  });
}

// A null result only clears URL policy. DNS validation happens separately.
export function checkUrl(u, blockHosts = []) {
  if (u.protocol !== "http:" && u.protocol !== "https:") return "scheme";
  if (u.username || u.password) return "credentials";
  if (u.port !== "") return "port"; // URL strips the default port.
  return checkHost(u.hostname, blockHosts);
}

// Return null for an allowed hostname, or a policy error code.
export function checkHost(hostname, blockHosts = []) {
  let h = String(hostname || "").toLowerCase();
  if (!h) return "host";
  if (h.startsWith("[") || h.includes(":")) return "ip"; // IPv6 literal, including IPv4-mapped
  // A fully qualified name may have one trailing root dot.
  if (h.endsWith(".")) h = h.slice(0, -1);
  if (!h || h.endsWith(".")) return "host";
  if (h.length > 253) return "host";
  const labels = h.split(".");
  if (labels.length < 2) return "host";
  const last = labels[labels.length - 1];
  // Direct callers can pass numeric labels that URL would normalize to dotted IPv4.
  if (/^(?:0x[0-9a-f]*|[0-9]+)$/.test(last) || /^[0-9.]+$/.test(h)) return "ip";
  if (!labels.every((l) => LABEL.test(l)) || !TLD.test(last)) return "host";
  for (const s of [...BLOCKED_SUFFIXES, ...normalizeBlockHosts(blockHosts)]) if (h === s || h.endsWith(`.${s}`)) return "blocked_host";
  return null;
}

export function parseUrl(input, { blockHosts = [], maxUrlLength = defaults.maxUrlLength } = {}) {
  let u;
  if (input instanceof URL) {
    if (input.href.length > maxUrlLength) throw new SafeFetchError("invalid_url", "bad characters or length");
    u = new URL(input.href);
  } else {
    if (typeof input !== "string") throw new SafeFetchError("invalid_url", "not text");
    const s = input.trim();
    if (!s || s.length > maxUrlLength || /[\s\u0000-\u001f\u007f\\]/.test(s)) throw new SafeFetchError("invalid_url", "bad characters or length");
    // Check for a port first because "example.com:" also matches the scheme pattern.
    const hostPort = /^[^/?#@:]+:(\d{1,5})(?=[/?#]|$)/.exec(s);
    const hasScheme = !hostPort && /^[a-z][a-z0-9+.-]*:/i.test(s);
    if (hasScheme && !/^https?:\/\//i.test(s)) throw new SafeFetchError("invalid_url", "scheme");
    try { u = new URL(hasScheme ? s : `${hostPort?.[1] === "80" ? "http" : "https"}://${s}`); } catch { throw new SafeFetchError("invalid_url", "unparseable"); }
  }
  const reason = checkUrl(u, blockHosts);
  if (reason) throw new SafeFetchError(reason === "blocked_host" ? "blocked_host" : "invalid_url", reason);
  u.hash = "";
  if (u.hostname.endsWith(".")) u.hostname = u.hostname.slice(0, -1);
  return u;
}

function parseV4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  // Reject ambiguous leading zeros rather than guessing the numeric base.
  if (m.slice(1).some((x) => x.length > 1 && x[0] === "0")) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

function expandV6(s) {
  let ip = s.toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  const v4 = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(ip);
  if (v4) {
    const o = parseV4(v4[1]);
    if (!o) return null;
    ip = ip.slice(0, -v4[1].length) + `${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const parts = ip.split("::");
  if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(":") : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(":") : [];
  const fill = parts.length === 2 ? 8 - head.length - tail.length : 0;
  if (fill < 0 || (parts.length === 1 && head.length !== 8)) return null;
  const all = [...head, ...Array(fill).fill("0"), ...tail];
  if (all.length !== 8 || !all.every((x) => /^[0-9a-f]{1,4}$/.test(x))) return null;
  return all.map((x) => parseInt(x, 16));
}

function v4Blocked([a, b, c]) {
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) || (a === 192 && b === 88 && c === 99) || (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
}

// Block unparseable addresses. IPv4-mapped IPv6 addresses follow the IPv4 rules.
export function isBlockedIp(ip) {
  const s = String(ip || "").trim();
  const v4 = parseV4(s);
  if (v4) return v4Blocked(v4);
  const w = expandV6(s);
  if (!w) return true;
  if (w.slice(0, 5).every((x) => x === 0) && (w[5] === 0xffff || w[5] === 0)) {
    // Reject ::, ::1 and deprecated IPv4-compatible addresses.
    return w[5] === 0 ? true : v4Blocked([w[6] >> 8, w[6] & 255, w[7] >> 8, w[7] & 255]);
  }
  if ((w[0] & 0xe000) !== 0x2000) return true; // outside 2000::/3 global unicast
  if (w[0] === 0x2001 && w[1] < 0x0200) return true; // 2001::/23 IETF protocol (Teredo, ORCHID...)
  if (w[0] === 0x2001 && w[1] === 0x0db8) return true; // documentation
  if (w[0] === 0x2002) return true; // 6to4 embeds an IPv4 address
  if (w[0] === 0x3fff && w[1] < 0x1000) return true; // documentation (2024)
  return false;
}

function request(fetchImpl, url, options) {
  const start = () => fetchImpl(url, options);
  return options.signal ? raceAbort(start, options.signal, discard) : start();
}

export function dohResolver({ dohUrl = defaults.dohUrl, fetch: f = globalThis.fetch } = {}) {
  return async (host, { signal } = {}) => {
    const ask = async (type) => {
      const url = new URL(dohUrl);
      url.searchParams.set("name", host);
      url.searchParams.set("type", type);
      let r;
      try { r = await request(f, url.href, { headers: { Accept: "application/dns-json" }, signal }); } catch (e) {
        if (signal?.aborted) throw e;
        throw new SafeFetchError("dns_failed", "resolver");
      }
      if (!r.ok) { discard(r); throw new SafeFetchError("dns_failed", "resolver"); }
      let j;
      try { j = await r.json(); } catch { throw new SafeFetchError("dns_failed", "resolver"); }
      // Accept NOERROR (0) and NXDOMAIN (3). A truncated answer could omit a blocked address.
      if (!j || typeof j !== "object" || ![0, 3].includes(Number(j.Status)) || j.TC === true) throw new SafeFetchError("dns_failed", "resolver");
      return (Array.isArray(j.Answer) ? j.Answer : []).filter((a) => a && (Number(a.type) === 1 || Number(a.type) === 28)).map((a) => String(a.data));
    };
    const [a, aaaa] = await Promise.all([ask("A"), ask("AAAA")]);
    return [...a, ...aaaa];
  };
}

// Load node:dns only when the caller opts into system resolution.
export async function systemResolver(host) {
  const { promises } = await import("node:dns");
  const found = await promises.lookup(host, { all: true });
  return found.map((x) => x.address);
}

function deadline(parent, ms) {
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort(new SafeFetchError("aborted"));
  if (parent?.aborted) onAbort(); else parent?.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => ctrl.abort(new SafeFetchError("timeout")), ms);
  return {
    signal: ctrl.signal,
    abort: (error) => ctrl.abort(error),
    done() {
      clearTimeout(timer);
      parent?.removeEventListener("abort", onAbort);
    },
  };
}

// Custom resolvers and fetch implementations may ignore the abort signal.
function raceAbort(start, signal, discardLate) {
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    Promise.resolve().then(() => {
      signal.throwIfAborted();
      return start();
    }).then((value) => {
      // Cancellation can win after fetch resolves but before its response is delivered.
      if (signal.aborted) discardLate?.(value);
      else resolve(value);
    }, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}

function classify(e, signal) {
  if (e instanceof SafeFetchError) return e;
  if (signal?.aborted && signal.reason instanceof SafeFetchError) return signal.reason;
  if (signal?.aborted) return new SafeFetchError("aborted");
  return new SafeFetchError("network");
}

async function discard(response) {
  try {
    await response.body?.cancel();
  } catch {
    // A locked body or failed cancellation must not mask the request error.
  }
}

// Restrict server-supplied text in error messages to a short media type.
function shownType(contentType) {
  const t = String(contentType || "").split(";")[0].trim();
  if (!t) return "none";
  return t.length <= 100 && /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(t) ? t : "other";
}

function typeAllowed(contentType, allowed) {
  if (!allowed) return true;
  const type = (contentType || "").split(";")[0].trim().toLowerCase();
  if (!type) return false;
  return allowed.some((t) => t === "*/*" || (t.endsWith("/*") ? type.startsWith(t.slice(0, -1)) : type === t));
}

async function readCapped(res, max, signal) {
  if (!res.body) return { bytes: new Uint8Array(), truncated: false };
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await raceAbort(() => reader.read(), signal);
      if (done) break;
      if (!value.byteLength) continue;
      const remaining = max - total;
      chunks.push(value.byteLength > remaining ? value.subarray(0, remaining) : value);
      total += value.byteLength;
      // At exactly max bytes, read again to distinguish EOF from truncation.
      if (total > max) break;
    }
  } finally {
    reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  const bytes = new Uint8Array(Math.min(total, max));
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes, truncated: total > max };
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const SENSITIVE = ["authorization", "cookie", "proxy-authorization"];

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
const MAX_TIMER_MS = 2 ** 31 - 1; // the largest delay setTimeout accepts

function toHeaders(h) {
  if (h === undefined || h === null) return {};
  const need = "give a Headers object, a list of [name, value] pairs, or a plain object of text values";
  let pairs;
  if (typeof Headers !== "undefined" && h instanceof Headers) pairs = [...h.entries()];
  else if (Array.isArray(h)) {
    if (!h.every((p) => Array.isArray(p) && p.length === 2)) throw badOption("headers", need);
    pairs = h;
  } else if (typeof h === "object" && [Object.prototype, null].includes(Object.getPrototypeOf(h))) pairs = Object.entries(h);
  else throw badOption("headers", need);
  const out = {};
  const seen = new Map(); // lower-case name -> the name used in out
  for (const [k, v] of pairs) {
    if (typeof k !== "string" || !HEADER_NAME.test(k) || !["string", "number"].includes(typeof v) || /[\r\n\0]/.test(String(v))) throw badOption("headers", need);
    const lower = k.toLowerCase();
    if (seen.has(lower)) out[seen.get(lower)] += `, ${v}`; else { seen.set(lower, k); out[k] = String(v); }
  }
  return out;
}

const isCount = (n, min, max) => Number.isSafeInteger(n) && n >= min && n <= max;

function readOptions(o = {}) {
  if (o === null || typeof o !== "object" || Array.isArray(o)) throw badOption("options", "pass an object, such as { maxBytes: 100000 }");
  const pick = (name, fallback) => (o[name] === undefined ? fallback : o[name]);
  const maxRedirects = pick("maxRedirects", defaults.maxRedirects);
  if (!isCount(maxRedirects, 0, 20)) throw badOption("maxRedirects", "use a whole number from 0 to 20");
  const maxBytes = pick("maxBytes", defaults.maxBytes);
  if (!isCount(maxBytes, 1, Number.MAX_SAFE_INTEGER)) throw badOption("maxBytes", "use a whole number of bytes, 1 or more");
  let timeoutMs = pick("timeoutMs", defaults.timeoutMs);
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) throw badOption("timeoutMs", "use a number of milliseconds above 0");
  timeoutMs = Math.min(timeoutMs, MAX_TIMER_MS);
  const maxUrlLength = pick("maxUrlLength", defaults.maxUrlLength);
  if (!isCount(maxUrlLength, 1, Number.MAX_SAFE_INTEGER)) throw badOption("maxUrlLength", "use a whole number of characters, 1 or more");
  let allowed = null;
  if (o.allowedContentTypes !== undefined && o.allowedContentTypes !== null) {
    const list = o.allowedContentTypes;
    const need = "give a list of types such as [\"text/html\"], [\"text/*\"] or [\"*/*\"]";
    if (!Array.isArray(list) || !list.length) throw badOption("allowedContentTypes", need);
    allowed = list.map((t) => {
      const type = typeof t === "string" ? t.split(";")[0].trim().toLowerCase() : "";
      if (!/^(?:\*\/\*|[a-z0-9.+-]+\/(?:\*|[a-z0-9.+-]+))$/.test(type)) throw badOption("allowedContentTypes", need);
      return type;
    });
  }
  const blockHosts = normalizeBlockHosts(o.blockHosts);
  for (const name of ["resolver", "fetch"]) if (o[name] !== undefined && typeof o[name] !== "function") throw badOption(name, "give a function");
  const s = o.signal;
  if (s !== undefined && s !== null && (typeof s.aborted !== "boolean" || typeof s.addEventListener !== "function" || typeof s.removeEventListener !== "function")) throw badOption("signal", "give an AbortSignal");
  const dohUrl = o.dohUrl;
  if (dohUrl !== undefined) {
    let ok = typeof dohUrl === "string";
    if (ok) { try { ok = /^https?:$/.test(new URL(dohUrl).protocol); } catch { ok = false; } }
    if (!ok) throw badOption("dohUrl", "give a full http or https address");
  }
  return { maxRedirects, maxBytes, timeoutMs, maxUrlLength, allowed, blockHosts, headers: toHeaders(o.headers), dohUrl, signal: s ?? undefined, resolver: o.resolver, fetch: o.fetch };
}

function redirectTarget(response, current, hop, { maxRedirects, blockHosts }) {
  discard(response);
  const location = response.headers.get("Location");
  if (!location) throw new SafeFetchError("bad_redirect", "no Location header");
  if (hop >= maxRedirects) throw new SafeFetchError("too_many_redirects");
  let next;
  try {
    next = new URL(location, current);
  } catch {
    throw new SafeFetchError("bad_redirect", "unparseable Location");
  }
  const reason = checkUrl(next, blockHosts);
  if (reason) throw new SafeFetchError(reason === "blocked_host" ? "blocked_host" : "bad_redirect", reason);
  next.hash = "";
  return next;
}

// One deadline covers resolution, HTTP hops and body reads. DNS checks are scoped to this call.
export async function safeFetch(input, options) {
  const opt = readOptions(options);
  const { maxBytes, timeoutMs, blockHosts, allowed, headers } = opt;
  const doFetch = opt.fetch ?? globalThis.fetch;
  const resolve = opt.resolver ?? dohResolver({ dohUrl: opt.dohUrl, fetch: doFetch });

  const start = parseUrl(input, { blockHosts, maxUrlLength: opt.maxUrlLength });
  const dl = deadline(opt.signal, timeoutMs);
  const { signal } = dl;
  const checkedHosts = new Set();
  try {
    let cur = start;
    for (let hop = 0; ; hop++) {
      const host = cur.hostname.replace(/\.$/, "");
      if (!checkedHosts.has(host)) {
        let ips;
        try {
          ips = await raceAbort(() => resolve(host, { signal }), signal);
        } catch (e) {
          if (e instanceof SafeFetchError || signal.aborted) throw e;
          throw new SafeFetchError("dns_failed", "resolver");
        }
        if (!Array.isArray(ips) || !ips.length) throw new SafeFetchError("dns_failed", "no addresses");
        if (ips.some(isBlockedIp)) throw new SafeFetchError("private_address");
        checkedHosts.add(host);
      }
      const res = await request(doFetch, cur.href, { method: "GET", redirect: "manual", headers: { ...headers }, signal });
      if (REDIRECTS.has(res.status)) {
        const next = redirectTarget(res, cur, hop, opt);
        if (next.origin !== cur.origin) {
          for (const key of Object.keys(headers)) {
            if (SENSITIVE.includes(key.toLowerCase())) delete headers[key];
          }
        }
        cur = next;
        continue;
      }
      if (!res.ok) { discard(res); throw new SafeFetchError("http_status", `status ${res.status}`, { status: res.status }); }
      const ctype = res.headers.get("Content-Type") || "";
      if (!typeAllowed(ctype, allowed)) { discard(res); throw new SafeFetchError("wrong_content_type", shownType(ctype)); }
      const { bytes, truncated } = await readCapped(res, maxBytes, signal);
      return {
        url: cur.href,
        status: res.status,
        headers: res.headers,
        redirects: hop,
        bytes,
        truncated,
        text: () => new TextDecoder().decode(bytes),
      };
    }
  } catch (e) {
    const error = classify(e, signal);
    dl.abort(error);
    throw error;
  } finally {
    dl.done();
  }
}
