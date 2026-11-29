// safe-fetch: fetch a URL that a stranger typed in, without letting them aim your server at
// machines they should not reach (SSRF). Zero dependencies. Web-standard APIs only (fetch, URL,
// AbortController, streams), so the same file runs on Cloudflare Workers, Node 20+, Deno and Bun.
//
// The defences, in order:
//   1. http or https only, no username or password, default port only
//   2. the host must be a public DNS name: IP addresses are refused in every spelling,
//      and local, internal and "name that points at the IP inside it" hosts are refused
//   3. the name must resolve only to public addresses (A and AAAA), checked on every hop
//   4. redirects are followed by hand and every hop goes back through 1 to 3
//   5. optional content-type allow list, a byte cap, and one deadline for everything

export const defaults = Object.freeze({
  maxRedirects: 3,
  maxBytes: 1.5 * 1024 * 1024,
  timeoutMs: 8000,
  maxUrlLength: 2048,
  dohUrl: "https://cloudflare-dns.com/dns-query",
});

// ---------------------------------------------------------------------------------------------
// Errors

const MESSAGES = {
  invalid_url: "That address cannot be fetched: use a plain http or https address with a public site name.",
  blocked_host: "That site name is on the refused list: use a public site name instead.",
  dns_failed: "The site name did not resolve: check the spelling, or try again in a moment.",
  private_address: "That name points at a private or internal address, so it was not fetched.",
  too_many_redirects: "The site redirected too many times: open it in a browser to find the real address.",
  bad_redirect: "The site redirected to an address that cannot be fetched.",
  http_status: "The site answered with an error status: check the address, or try again later.",
  wrong_content_type: "The site sent a kind of file that is not allowed here.",
  timeout: "The site took too long to answer: try again, or raise timeoutMs.",
  aborted: "The request was cancelled.",
  network: "Could not connect to the site: check the address, or try again later.",
  bad_option: "An option has a value that is not allowed.",
};

export class SafeFetchError extends Error {
  // code is stable and safe to switch on; reason is a short detail; status is set for http_status.
  // Nothing from the network or from the typed address is ever put in the message or the reason:
  // they are fixed words, numbers, or a content type that passed a strict pattern.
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

// ---------------------------------------------------------------------------------------------
// Names

// Names that never point at a public website, plus the well-known "any name resolves to the
// IP written inside it" services. Callers add their own with the blockHosts option.
export const BLOCKED_SUFFIXES = Object.freeze([
  "localhost", "local", "internal", "arpa", "lan", "home", "corp", "intranet", "private", "localdomain",
  "test", "example", "invalid", "onion", "alt",
  "nip.io", "sslip.io", "xip.io", "localtest.me", "lvh.me", "vcap.me", "traefik.me", "1u.ms",
]);
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

const badOption = (name, need) => new SafeFetchError("bad_option", name, { need });

// Turns each blockHosts entry into a bare lower-case punycode name. Accepts " Corp-Tools.io ",
// "*.corp-tools.io", ".corp-tools.io", "https://corp-tools.io/x", "corp-tools.io:443" and "bücher.de".
// Throws bad_option for an entry it cannot understand, so a typo can never silently match nothing.
export function normalizeBlockHosts(list) {
  if (list === undefined || list === null) return [];
  if (!Array.isArray(list)) throw badOption("blockHosts", "give a list of site names, such as [\"corp-tools.io\"]");
  return list.map((entry) => {
    const bad = () => badOption("blockHosts", "each entry must be a site name such as \"corp-tools.io\"");
    if (typeof entry !== "string") throw bad();
    let t = entry.trim().replace(/^\*\./, "").replace(/^\./, "");
    if (!t) throw bad();
    let u;
    try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : `http://${t}`); } catch { throw bad(); }
    if (u.username || u.password) throw bad();
    const h = u.hostname.replace(/\.$/, "");
    if (!h || h.includes(":") || h.includes("..")) throw bad();
    return h;
  });
}

// Returns null when the URL may be fetched, otherwise a short reason.
export function checkUrl(u, blockHosts = []) {
  if (u.protocol !== "http:" && u.protocol !== "https:") return "scheme";
  if (u.username || u.password) return "credentials";
  if (u.port !== "") return "port"; // the parser drops :80 on http and :443 on https; anything else is explicit
  return checkHost(u.hostname, blockHosts);
}

// Returns null when the host is a public DNS name, otherwise "host", "ip" or "blocked_host".
export function checkHost(hostname, blockHosts = []) {
  let h = String(hostname || "").toLowerCase();
  if (!h) return "host";
  if (h.startsWith("[") || h.includes(":")) return "ip"; // IPv6 literal, including IPv4-mapped
  if (h.endsWith(".")) h = h.slice(0, -1); // one trailing dot is the same name...
  if (!h || h.endsWith(".")) return "host"; // ...two is not a name at all
  if (h.length > 253) return "host";
  const labels = h.split(".");
  if (labels.length < 2) return "host"; // "localhost", "metadata", "0", bare words
  const last = labels[labels.length - 1];
  // The URL parser already turns decimal, octal and hex IPv4 into dotted form. Refuse any
  // all-numeric or hex-looking final label as well, so no spelling of an address gets through.
  if (/^(?:0x[0-9a-f]*|[0-9]+)$/.test(last) || /^[0-9.]+$/.test(h)) return "ip";
  if (!labels.every((l) => LABEL.test(l)) || !TLD.test(last)) return "host";
  for (const s of [...BLOCKED_SUFFIXES, ...normalizeBlockHosts(blockHosts)]) if (h === s || h.endsWith(`.${s}`)) return "blocked_host";
  return null;
}

// Turns what a person typed into a URL we may fetch. "example.com" means https://example.com.
export function parseUrl(input, { blockHosts = [], maxUrlLength = defaults.maxUrlLength } = {}) {
  let u;
  if (input instanceof URL) {
    if (input.href.length > maxUrlLength) throw new SafeFetchError("invalid_url", "bad characters or length");
    u = new URL(input.href);
  } else {
    if (typeof input !== "string") throw new SafeFetchError("invalid_url", "not text");
    const s = input.trim();
    if (!s || s.length > maxUrlLength || /[\s\u0000-\u001f\u007f\\]/.test(s)) throw new SafeFetchError("invalid_url", "bad characters or length");
    // "example.com:443" is a host and a port, not a scheme called "example.com". Port 80 means http.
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

// ---------------------------------------------------------------------------------------------
// Addresses

function parseV4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return null;
  // A leading zero ("012") is octal to the operating system and decimal to us: unparseable, so blocked.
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

// True for any address that is not plainly public: private, loopback, link-local, CGNAT,
// documentation, multicast, reserved, and IPv6 forms that embed or tunnel an IPv4 address.
// Anything it cannot parse counts as blocked.
export function isBlockedIp(ip) {
  const s = String(ip || "").trim();
  const v4 = parseV4(s);
  if (v4) return v4Blocked(v4);
  const w = expandV6(s);
  if (!w) return true;
  if (w.slice(0, 5).every((x) => x === 0) && (w[5] === 0xffff || w[5] === 0)) {
    // ::ffff:a.b.c.d (mapped) is judged by its IPv4 part. ::a.b.c.d (deprecated compatible form),
    // :: and ::1 are all outside 2000::/3 and blocked.
    return w[5] === 0 ? true : v4Blocked([w[6] >> 8, w[6] & 255, w[7] >> 8, w[7] & 255]);
  }
  if ((w[0] & 0xe000) !== 0x2000) return true; // outside 2000::/3 global unicast
  if (w[0] === 0x2001 && w[1] < 0x0200) return true; // 2001::/23 IETF protocol (Teredo, ORCHID...)
  if (w[0] === 0x2001 && w[1] === 0x0db8) return true; // documentation
  if (w[0] === 0x2002) return true; // 6to4 embeds an IPv4 address
  if (w[0] === 0x3fff && w[1] < 0x1000) return true; // documentation (2024)
  return false;
}

// ---------------------------------------------------------------------------------------------
// DNS

// The default resolver: DNS over HTTPS (JSON form), asking for A and AAAA. Returns every address.
// It asks a public DNS service, so it sees the public view of the name. The connection itself uses
// your machine's own DNS. On Node, Bun and Deno servers use systemResolver instead.
export function dohResolver({ dohUrl = defaults.dohUrl, fetch: f = globalThis.fetch } = {}) {
  return async (host, { signal } = {}) => {
    const ask = async (type) => {
      const url = new URL(dohUrl);
      url.searchParams.set("name", host);
      url.searchParams.set("type", type);
      let r;
      try { r = await f(url.href, { headers: { Accept: "application/dns-json" }, signal }); } catch (e) {
        if (signal?.aborted) throw e;
        throw new SafeFetchError("dns_failed", "resolver");
      }
      if (!r.ok) throw new SafeFetchError("dns_failed", "resolver");
      let j;
      try { j = await r.json(); } catch { throw new SafeFetchError("dns_failed", "resolver"); }
      // Status 0 is an answer and 3 is "no such name". Anything else (SERVFAIL, REFUSED...) or a
      // cut-short answer (TC) is not an answer we can trust, so it fails closed.
      if (!j || typeof j !== "object" || ![0, 3].includes(Number(j.Status)) || j.TC === true) throw new SafeFetchError("dns_failed", "resolver");
      return (Array.isArray(j.Answer) ? j.Answer : []).filter((a) => a && (Number(a.type) === 1 || Number(a.type) === 28)).map((a) => String(a.data));
    };
    const [a, aaaa] = await Promise.all([ask("A"), ask("AAAA")]);
    return [...a, ...aaaa];
  };
}

// The resolver to use on Node, Bun and Deno servers: it asks the machine's own DNS, the same view
// the real connection will use, so a name cannot look public here and private there. It loads
// node:dns only when called, so the file still loads on Workers (where it is not available).
export async function systemResolver(host) {
  const { promises } = await import("node:dns");
  const found = await promises.lookup(host, { all: true });
  return found.map((x) => x.address);
}

// ---------------------------------------------------------------------------------------------
// Fetching

// An AbortController that follows an optional parent signal and gives up after ms.
function deadline(parent, ms) {
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort(new SafeFetchError("aborted"));
  if (parent?.aborted) onAbort(); else parent?.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => ctrl.abort(new SafeFetchError("timeout")), ms);
  return { signal: ctrl.signal, done: () => { clearTimeout(timer); parent?.removeEventListener("abort", onAbort); } };
}

// Rejects as soon as the signal aborts, even if the thing awaited ignores the signal.
function raceAbort(promise, signal) {
  if (signal.aborted) return Promise.reject(signal.reason);
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}

function classify(e, signal) {
  if (e instanceof SafeFetchError) return e;
  if (signal?.aborted && signal.reason instanceof SafeFetchError) return signal.reason;
  if (signal?.aborted) return new SafeFetchError("aborted");
  return new SafeFetchError("network");
}

const discard = (res) => { try { Promise.resolve(res.body?.cancel()).catch(() => {}); } catch { /* already closed */ } };

// The server chooses this text, so only a plain "type/subtype" is ever shown; anything else is "other".
function shownType(contentType) {
  const t = String(contentType || "").split(";")[0].trim();
  if (!t) return "none";
  return t.length <= 100 && /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(t) ? t : "other";
}

function typeAllowed(contentType, allowed) {
  if (!allowed) return true;
  const type = (contentType || "").split(";")[0].trim().toLowerCase();
  if (!type) return false;
  return allowed.some((a) => {
    const t = String(a).trim().toLowerCase();
    return t === "*/*" || (t.endsWith("/*") ? type.startsWith(t.slice(0, -1)) : type === t);
  });
}

// Reads at most max bytes, then stops pulling from the source.
async function readCapped(res, max, signal) {
  const chunks = [];
  let total = 0;
  let truncated = false;
  if (res.body) {
    const reader = res.body.getReader();
    try {
      for (;;) {
        const { done, value } = await raceAbort(reader.read(), signal);
        if (done) break;
        chunks.push(value);
        total += value.byteLength;
        if (total > max) { truncated = true; break; }
      }
    } finally {
      reader.cancel().catch(() => {});
    }
  }
  const out = new Uint8Array(Math.min(total, max));
  let at = 0;
  for (const c of chunks) {
    const room = out.length - at;
    if (room <= 0) break;
    out.set(c.byteLength > room ? c.subarray(0, room) : c, at);
    at += Math.min(c.byteLength, room);
  }
  return { bytes: out, truncated };
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const SENSITIVE = ["authorization", "cookie", "proxy-authorization"];

const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/i;
const MAX_TIMER_MS = 2 ** 31 - 1; // the largest delay setTimeout accepts

// Accepts a Headers object, a list of [name, value] pairs, or a plain object. Returns a plain object.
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

// Checks every option once, before any lookup or request, and returns clean values.
function readOptions(options) {
  if (options === undefined) options = {};
  if (options === null || typeof options !== "object" || Array.isArray(options)) throw badOption("options", "pass an object, such as { maxBytes: 100000 }");
  const o = options;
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
  if (s !== undefined && s !== null && (typeof s.aborted !== "boolean" || typeof s.addEventListener !== "function")) throw badOption("signal", "give an AbortSignal");
  let dohUrl = o.dohUrl;
  if (dohUrl !== undefined) {
    let ok = typeof dohUrl === "string";
    if (ok) { try { ok = /^https?:$/.test(new URL(dohUrl).protocol); } catch { ok = false; } }
    if (!ok) throw badOption("dohUrl", "give a full http or https address");
  }
  return { maxRedirects, maxBytes, timeoutMs, maxUrlLength, allowed, blockHosts, headers: toHeaders(o.headers), dohUrl, signal: s ?? undefined, resolver: o.resolver, fetch: o.fetch };
}

// Fetch a URL a stranger gave you. Resolves to
//   { url, status, headers, redirects, bytes, truncated, text() }
// or throws a SafeFetchError whose .code says why. Options (all optional, all checked first;
// a bad value throws bad_option before any lookup or request):
//   maxRedirects 3 (0 to 20), maxBytes 1.5 MB, timeoutMs 8000 (one deadline for DNS, every hop and
//   the body; above 2147483647 is cut to that), allowedContentTypes (e.g. ["text/html"], "text/*"
//   and "*/*" work; default any), blockHosts (extra host suffixes to refuse), headers (Headers,
//   pairs or object), signal, resolver (host, {signal}) => Promise<string[]>, fetch, dohUrl.
export async function safeFetch(input, options) {
  const opt = readOptions(options);
  const { maxRedirects, maxBytes, timeoutMs, blockHosts, allowed } = opt;
  const doFetch = opt.fetch ?? globalThis.fetch;
  const resolve = opt.resolver ?? dohResolver({ dohUrl: opt.dohUrl, fetch: doFetch });
  const headers = opt.headers;

  const start = parseUrl(input, { blockHosts, maxUrlLength: opt.maxUrlLength });
  const dl = deadline(opt.signal, timeoutMs);
  const { signal } = dl;
  const memo = new Map();
  try {
    let cur = start;
    for (let hop = 0; ; hop++) {
      const reason = checkUrl(cur, blockHosts);
      if (reason) throw new SafeFetchError(reason === "blocked_host" ? "blocked_host" : "bad_redirect", reason);
      const host = cur.hostname.replace(/\.$/, "");
      if (!memo.has(host)) {
        memo.set(host, raceAbort(Promise.resolve().then(() => resolve(host, { signal })), signal).catch((e) => {
          // A resolver that throws, or a DNS service that fails, is a DNS failure. A deadline or a cancel is not.
          if (e instanceof SafeFetchError || signal.aborted) throw e;
          throw new SafeFetchError("dns_failed", "resolver");
        }).then((ips) => {
          if (!Array.isArray(ips) || !ips.length) throw new SafeFetchError("dns_failed", "no addresses");
          if (ips.some(isBlockedIp)) throw new SafeFetchError("private_address");
        }));
      }
      await memo.get(host);
      const res = await raceAbort(doFetch(cur.href, { method: "GET", redirect: "manual", headers: { ...headers }, signal }), signal);
      if (REDIRECTS.has(res.status)) {
        discard(res);
        const loc = res.headers.get("Location");
        if (!loc) throw new SafeFetchError("bad_redirect", "no Location header");
        if (hop >= maxRedirects) throw new SafeFetchError("too_many_redirects");
        let next;
        try { next = new URL(loc, cur); } catch { throw new SafeFetchError("bad_redirect", "unparseable Location"); }
        next.hash = "";
        if (next.origin !== cur.origin) for (const k of Object.keys(headers)) if (SENSITIVE.includes(k.toLowerCase())) delete headers[k];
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
    throw classify(e, signal);
  } finally {
    dl.done();
  }
}
