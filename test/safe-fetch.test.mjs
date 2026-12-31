// HTTP requests use fixtures. System DNS tests use localhost and an invalid name.
import { test } from "node:test";
import { setImmediate as nextTurn } from "node:timers/promises";
import assert from "node:assert/strict";
import { safeFetch, SafeFetchError, checkUrl, checkHost, isBlockedIp, parseUrl, dohResolver, systemResolver, normalizeBlockHosts, defaults } from "../src/safe-fetch.mjs";

const PUBLIC_IP = "93.184.215.14";

function world() {
  const w = { calls: [], lookups: [], dns: {}, pages: {} };
  w.resolver = async (host) => { w.lookups.push(host); return w.dns[host] ?? [PUBLIC_IP]; };
  w.fetch = async (input, init = {}) => {
    const url = String(input);
    w.calls.push({ url, init });
    if (init.signal?.aborted) throw init.signal.reason;
    const page = w.pages[url];
    if (!page) throw new TypeError("fetch failed");
    return page(init);
  };
  w.get = (input, options = {}) => safeFetch(input, { resolver: w.resolver, fetch: w.fetch, ...options });
  return w;
}
const html = (body, headers = {}) => () => new Response(body, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8", ...headers } });
const redirect = (to, status = 301) => () => new Response(null, { status, headers: { Location: to } });
const refused = async (promise, code) => {
  await assert.rejects(promise, (e) => e instanceof SafeFetchError && (!code || e.code === code) && typeof e.message === "string" && e.message.length > 0);
};

const HOSTILE = [
  // Loopback and unspecified addresses
  "http://127.0.0.1/", "http://127.1/", "http://2130706433/", "http://0x7f000001/", "http://017700000001/",
  "http://0177.0.0.1/", "http://0x7f.0x0.0x0.0x1/", "http://0x7f.1/", "http://%31%32%37.0.0.1/", "http://①②⑦.0.0.1/",
  "http://127.0.0.1./", "http://0/", "http://0.0.0.0/", "http://[::]/", "http://[::1]/", "http://[0:0:0:0:0:0:0:1]/",
  "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/", "http://[fe80::1%25eth0]/",
  // Private, link-local, CGNAT and public IP literals
  "http://10.0.0.1/", "http://192.168.1.1/", "http://172.16.0.1/", "http://100.64.0.1/", "http://169.254.169.254/latest/meta-data/",
  "http://[::ffff:a9fe:a9fe]/", "http://1.1.1.1/", "http://[2606:4700:4700::1111]/",
  // Internal names, wildcard DNS services and invalid labels
  "http://localhost/", "http://LOCALHOST./", "http://localhost:8787/", "http://app.localhost/", "http://printer.local/",
  "http://metadata.google.internal/computeMetadata/v1/", "http://router.lan/", "http://1.0.0.127.in-addr.arpa/",
  "http://metadata/", "http://intranet/", "http://127.0.0.1.nip.io/", "http://10.0.0.1.sslip.io/",
  "http://example.com../", "http://exa_mple.com/", "http://-example.com/", `http://${"a".repeat(64)}.com/`,
  // Schemes, credentials and ports
  "ftp://example.com/", "file:///etc/passwd", "javascript:alert(1)", "data:text/html,hi", "gopher://example.com:70/",
  "ws://example.com/", "http://user:pass@example.com/", "http://example.com@127.0.0.1/", "https://example.com:8443/",
  "http://example.com:22/", "https://example.com:80/", "http://example.com:443/", "http://example.com\\@127.0.0.1/",
  " http://exam ple.com/", "", "   ",
];

test("invalid and blocked URLs fail before DNS or HTTP", async () => {
  assert.ok(HOSTILE.length >= 55);
  const w = world();
  for (const url of HOSTILE) {
    await refused(w.get(url), undefined);
    await assert.rejects(w.get(url), (e) => ["invalid_url", "blocked_host"].includes(e.code), url);
  }
  assert.equal(w.calls.length, 0, "a hostile address made a request");
  assert.equal(w.lookups.length, 0, "a hostile address made a DNS lookup");
});

test("invalid input types and oversized URL strings are rejected", async () => {
  const w = world();
  for (const v of [42, null, undefined, {}, ["http://example.com"], `https://example.com/${"a".repeat(2100)}`]) await refused(w.get(v), "invalid_url");
  assert.equal(w.calls.length, 0);
});

test("parseUrl rejects loopback aliases", () => {
  for (const s of ["127.0.0.1", "127.1", "2130706433", "0x7f000001", "017700000001", "0177.0.0.1", "0x7f.0.0.1", "[::ffff:127.0.0.1]", "[::ffff:7f00:1]", "[::1]", "127.0.0.1.nip.io", "localhost"]) {
    assert.throws(() => parseUrl(`http://${s}/`), SafeFetchError, s);
  }
});

test("ordinary addresses are accepted and normalised", () => {
  assert.equal(parseUrl("example.com").href, "https://example.com/");
  assert.equal(parseUrl("  Example.COM./menu?x=1#top ").href, "https://example.com/menu?x=1");
  assert.equal(parseUrl("http://www.example.co.uk").href, "http://www.example.co.uk/");
  assert.equal(parseUrl("https://example.com:443/").href, "https://example.com/");
  assert.equal(parseUrl("bücher.example.de").hostname, "xn--bcher-kva.example.de");
  assert.equal(parseUrl(new URL("https://example.com/a#b")).href, "https://example.com/a");
  assert.equal(checkUrl(new URL("https://example.com/")), null);
});

test("blockHosts covers domains and subdomains on initial requests and redirects", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = html("ok");
  await refused(w.get("https://admin.corp-tools.io/", { blockHosts: ["corp-tools.io"] }), "blocked_host");
  await refused(w.get("https://corp-tools.io/", { blockHosts: ["*.corp-tools.io", "corp-tools.io"] }), "blocked_host");
  assert.equal(checkHost("example-shop.com", ["corp-tools.io"]), null);
  assert.equal((await w.get("https://example-shop.com/", { blockHosts: ["corp-tools.io"] })).status, 200);
  w.pages["https://example-shop.com/"] = redirect("https://corp-tools.io/x");
  await refused(w.get("https://example-shop.com/", { blockHosts: ["corp-tools.io"] }), "blocked_host");
  assert.equal(w.calls.length, 2);
});

test("isBlockedIp rejects private, reserved and malformed addresses", () => {
  for (const ip of ["10.1.1.1", "127.0.0.1", "0.0.0.0", "100.64.1.1", "169.254.1.1", "172.31.255.255", "192.168.0.1", "198.18.0.1",
    "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:192.168.1.1", "::ffff:c0a8:101",
    "64:ff9b::a00:1", "2001:db8::1", "2002:c0a8:101::1", "2001::1", "ff02::1", "not-an-ip", "", "999.1.1.1"]) assert.equal(isBlockedIp(ip), true, ip);
  for (const ip of ["93.184.215.14", "8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "2a00:1450:4001:80b::200e", "::ffff:8.8.8.8"]) {
    assert.equal(isBlockedIp(ip), false, ip);
  }
});

test("names that resolve to private networks are refused before any request", async () => {
  const w = world();
  for (const ips of [["10.0.0.5"], ["127.0.0.1"], ["169.254.169.254"], [PUBLIC_IP, "192.168.0.10"], ["::1"], ["fd00::1"], ["::ffff:10.1.2.3"], ["100.100.100.200"]]) {
    w.dns["sneaky.example-shop.com"] = ips;
    w.pages["https://sneaky.example-shop.com/"] = html("hi");
    await refused(w.get("https://sneaky.example-shop.com/"), "private_address");
  }
  assert.equal(w.calls.length, 0, "a private name was fetched");
});

test("a name with no addresses, or a resolver that fails, is dns_failed", async () => {
  const w = world();
  w.dns["gone.example-shop.com"] = [];
  await refused(w.get("https://gone.example-shop.com/"), "dns_failed");
  await refused(safeFetch("https://x.example-shop.com/", { resolver: async () => { throw new Error("boom"); }, fetch: w.fetch }), "dns_failed");
  assert.equal(w.calls.length, 0);
});

test("the default resolver asks DNS over HTTPS for A and AAAA, and refuses private answers", async () => {
  const asked = [];
  const doh = async (input) => {
    const u = new URL(String(input));
    asked.push(`${u.origin}${u.pathname} ${u.searchParams.get("name")} ${u.searchParams.get("type")}`);
    const type = u.searchParams.get("type");
    const answers = { "a.example-shop.com": ["93.184.215.14"], "b.example-shop.com": ["10.0.0.9"] }[u.searchParams.get("name")] || [];
    const Answer = [{ type: 5, data: "alias.example." }, ...answers.filter((ip) => (type === "A") !== ip.includes(":")).map((data) => ({ type: type === "A" ? 1 : 28, data }))];
    return Response.json({ Status: 0, Answer });
  };
  const fetch = async (input, init) => (String(input).startsWith(defaults.dohUrl) ? doh(input) : html("ok")(init));
  const r = await safeFetch("https://a.example-shop.com/", { fetch });
  assert.equal(r.text(), "ok");
  assert.deepEqual(asked, [`${defaults.dohUrl} a.example-shop.com A`, `${defaults.dohUrl} a.example-shop.com AAAA`]);
  await refused(safeFetch("https://b.example-shop.com/", { fetch }), "private_address");
  const resolve = dohResolver({ fetch: async () => new Response("no", { status: 500 }) });
  await refused(resolve("x.example-shop.com", {}), "dns_failed");
});

test("same-host redirects reuse the DNS check", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = redirect("/a");
  w.pages["https://example-shop.com/a"] = html("done");
  await w.get("https://example-shop.com/");
  assert.deepEqual(w.lookups, ["example-shop.com"]);
});

test("redirect targets pass URL and DNS checks before the next request", async () => {
  const w = world();
  const hostile = ["http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://localhost/admin",
    "https://example-shop.com:8443/", "file:///etc/passwd", "http://user@example-shop.com/", "http://0x7f000001/", "gopher://example-shop.com/"];
  for (const to of hostile) {
    w.calls = [];
    w.pages["https://example-shop.com/"] = redirect(to, 302);
    await refused(w.get("https://example-shop.com/"), "bad_redirect");
    assert.deepEqual(w.calls.map((c) => c.url), ["https://example-shop.com/"], to);
    for (const c of w.calls) assert.equal(c.init.redirect, "manual");
  }
  w.calls = [];
  w.dns["rebind.example-shop.com"] = ["10.9.8.7"];
  w.pages["https://example-shop.com/"] = redirect("https://rebind.example-shop.com/");
  await refused(w.get("https://example-shop.com/"), "private_address");
  assert.equal(w.calls.length, 1);
});

test("relative redirects resolve against the current URL and count toward the default limit of three", async () => {
  const w = world();
  w.pages["http://example-shop.com/"] = redirect("https://example-shop.com/");
  w.pages["https://example-shop.com/"] = redirect("/home", 308);
  w.pages["https://example-shop.com/home"] = redirect("https://www.example-shop.com/home#frag", 307);
  w.pages["https://www.example-shop.com/home"] = html("<h1>hi</h1>");
  const ok = await w.get("http://example-shop.com/");
  assert.equal(ok.redirects, 3);
  assert.equal(ok.url, "https://www.example-shop.com/home");
  assert.equal(ok.text(), "<h1>hi</h1>");

  w.calls = [];
  w.pages["https://www.example-shop.com/home"] = redirect("https://www.example-shop.com/again");
  w.pages["https://www.example-shop.com/again"] = html("x");
  await refused(w.get("http://example-shop.com/"), "too_many_redirects");
  assert.equal(w.calls.length, 4);
  assert.equal((await w.get("http://example-shop.com/", { maxRedirects: 4 })).redirects, 4);
});

test("a redirect with no Location is refused", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = () => new Response(null, { status: 302 });
  await refused(w.get("https://example-shop.com/"), "bad_redirect");
});

test("credentials are dropped when a redirect leaves the site", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = redirect("https://other-site.com/");
  w.pages["https://other-site.com/"] = html("x");
  await w.get("https://example-shop.com/", { headers: { Authorization: "Bearer s3cret", Accept: "text/html" } });
  assert.equal(w.calls[0].init.headers.Authorization, "Bearer s3cret");
  assert.equal(w.calls[1].init.headers.Authorization, undefined);
  assert.equal(w.calls[1].init.headers.Accept, "text/html");
});

test("any content type is allowed by default; allowedContentTypes narrows it", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = () => new Response("{}", { headers: { "Content-Type": "application/json" } });
  assert.equal((await w.get("https://example-shop.com/")).text(), "{}");
  for (const type of ["application/json", "image/png", "text/plain", "application/xhtml+xml", "text/htmlx", ""]) {
    w.pages["https://example-shop.com/"] = type
      ? () => new Response("<h1>x</h1>", { headers: { "Content-Type": type } })
      : () => new Response(new Blob(["<h1>x</h1>"]).stream());
    await refused(w.get("https://example-shop.com/", { allowedContentTypes: ["text/html"] }), "wrong_content_type");
  }
  w.pages["https://example-shop.com/"] = html("ok", { "Content-Type": "TEXT/HTML ; charset=utf-8" });
  assert.equal((await w.get("https://example-shop.com/", { allowedContentTypes: ["text/html"] })).status, 200);
  w.pages["https://example-shop.com/"] = html("ok", { "Content-Type": "text/plain" });
  assert.equal((await w.get("https://example-shop.com/", { allowedContentTypes: ["text/*"] })).status, 200);
});

test("the reader returns maxBytes and stops before draining the stream", async () => {
  const w = world();
  let pulled = 0;
  const chunk = new TextEncoder().encode(`<p>${"x".repeat(64 * 1024 - 7)}</p>`);
  w.pages["https://example-shop.com/"] = () => new Response(new ReadableStream({
    pull(c) { pulled++; if (pulled > 200) c.close(); else c.enqueue(chunk); },
  }, { highWaterMark: 0 }), { headers: { "Content-Type": "text/html" } });
  const r = await w.get("https://example-shop.com/");
  assert.equal(r.bytes.length, defaults.maxBytes);
  assert.equal(r.truncated, true);
  assert.ok(pulled <= 26, `pulled ${pulled} chunks`);
});

test("the byte limit preserves the exact prefix across chunk boundaries", async () => {
  const w = world();
  const url = "https://example-shop.com/";
  for (const [chunks, truncated] of [
    [["abcde"], false],
    [["abcdef"], true],
    [["ab", "", "cde", ""], false],
    [["abcde", "", "f"], true],
    [["ab", "cdefg"], true],
  ]) {
    w.pages[url] = () => new Response(new ReadableStream({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
        controller.close();
      },
    }));
    const result = await w.get(url, { maxBytes: 5 });
    assert.equal(result.text(), "abcde");
    assert.equal(result.truncated, truncated);
  }
});

test("a bodyless success returns empty bytes without truncation", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = () => new Response(null, { status: 204 });
  const result = await w.get("https://example-shop.com/");
  assert.equal(result.bytes.length, 0);
  assert.equal(result.truncated, false);
});

test("a site slower than the deadline reports timeout, even if fetch ignores the signal", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = (init) => new Promise((_, reject) => {
    init.signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
  });
  const t0 = Date.now();
  await refused(w.get("https://example-shop.com/", { timeoutMs: 60 }), "timeout");
  assert.ok(Date.now() - t0 < 2000);
  await refused(safeFetch("https://example-shop.com/", { timeoutMs: 40, resolver: w.resolver, fetch: () => new Promise(() => {}) }), "timeout");
});

test("a slow resolver counts against the same deadline", async () => {
  const w = world();
  await refused(safeFetch("https://example-shop.com/", { timeoutMs: 40, resolver: () => new Promise(() => {}), fetch: w.fetch }), "timeout");
  assert.equal(w.calls.length, 0);
});

test("a site that sends headers then stalls the body also reports timeout", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = () => new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("<title>x")); } }), { headers: { "Content-Type": "text/html" } });
  await refused(w.get("https://example-shop.com/", { timeoutMs: 80 }), "timeout");
});

test("the caller's own signal cancels the fetch", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = (init) => new Promise((_, reject) => init.signal.addEventListener("abort", () => reject(init.signal.reason)));
  const ctrl = new AbortController();
  const p = w.get("https://example-shop.com/", { signal: ctrl.signal });
  await nextTurn();
  assert.equal(w.calls.length, 1);
  ctrl.abort();
  await refused(p, "aborted");
  assert.equal(w.calls[0].init.signal.aborted, true);
});

test("error statuses keep their number; connection failures are network", async () => {
  const w = world();
  for (const status of [401, 403, 404, 429, 500, 503]) {
    w.pages["https://example-shop.com/"] = () => new Response("no", { status, headers: { "Content-Type": "text/html" } });
    await assert.rejects(w.get("https://example-shop.com/"), (e) => e.code === "http_status" && e.status === status && e.message.includes(String(status)));
  }
  delete w.pages["https://example-shop.com/"];
  await refused(w.get("https://example-shop.com/"), "network");
});

test("errors are typed, have stable codes and one plain sentence", async () => {
  const w = world();
  try { await w.get("http://127.0.0.1/"); assert.fail("should refuse"); } catch (e) {
    assert.ok(e instanceof SafeFetchError && e instanceof Error);
    assert.equal(e.name, "SafeFetchError");
    assert.equal(e.code, "invalid_url");
    assert.equal(e.reason, "ip");
    assert.match(e.message, /^That address cannot be fetched: .*\.\s\(ip\)$/);
  }
});

test("a good fetch returns bytes, text, status and headers", async () => {
  const w = world();
  w.pages["https://example-shop.com/page"] = html("<title>héllo</title>", { "X-Thing": "1" });
  const r = await w.get(new URL("https://example-shop.com/page#x"), { allowedContentTypes: ["text/html"] });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("x-thing"), "1");
  assert.equal(r.text(), "<title>héllo</title>");
  assert.ok(r.bytes instanceof Uint8Array);
  assert.equal(r.truncated, false);
  assert.equal(w.calls[0].init.method, "GET");
});

const dohWorld = (answer) => async (input, init) => {
  const u = new URL(String(input));
  if (!String(input).startsWith(defaults.dohUrl)) return html("ok")(init);
  return Response.json(answer(u.searchParams.get("type"), u));
};

test("systemResolver asks the machine's own DNS and returns plain addresses", async () => {
  const ips = await systemResolver("localhost");
  assert.ok(Array.isArray(ips) && ips.length > 0);
  for (const ip of ips) assert.equal(typeof ip, "string");
  assert.ok(ips.every(isBlockedIp));
  await assert.rejects(systemResolver("bad name with spaces"));
  const w = world();
  await refused(safeFetch("https://x.example-shop.com/", { resolver: async () => systemResolver("bad name with spaces"), fetch: w.fetch }), "dns_failed");
});

test("DoH: a failed A answer (SERVFAIL, REFUSED, truncated) fails closed even if AAAA looks public", async () => {
  for (const bad of [{ Status: 2 }, { Status: 5 }, { Status: 1 }, { Status: 0, TC: true }, {}, { Status: "2" }]) {
    const fetch = dohWorld((type) => (type === "A" ? { ...bad, Answer: [] } : { Status: 0, Answer: [{ type: 28, data: "2606:4700:4700::1111" }] }));
    await refused(safeFetch("https://a.example-shop.com/", { fetch }), "dns_failed");
  }
  // This resolver accepts an A record even if the AAAA query returns NXDOMAIN.
  const fetch = dohWorld((type) => (type === "A" ? { Status: 0, Answer: [{ type: 1, data: PUBLIC_IP }] } : { Status: 3 }));
  assert.equal((await safeFetch("https://a.example-shop.com/", { fetch })).text(), "ok");
});

test("DoH: answer types are compared as numbers, so a private A record typed \"1\" is still caught", async () => {
  const fetch = dohWorld((type) => ({ Status: 0, Answer: type === "A" ? [{ type: "1", data: "10.0.0.9" }] : [] }));
  await refused(safeFetch("https://a.example-shop.com/", { fetch }), "private_address");
});

test("DoH: a non-JSON answer or a failed DoH request is dns_failed", async () => {
  await refused(safeFetch("https://a.example-shop.com/", { fetch: async () => new Response("<html>", { status: 200 }) }), "dns_failed");
  await refused(safeFetch("https://a.example-shop.com/", { fetch: async () => { throw new TypeError("fetch failed"); } }), "dns_failed");
  await refused(safeFetch("https://a.example-shop.com/", { fetch: async () => new Response("no", { status: 503 }) }), "dns_failed");
});

test("DoH: the abort signal reaches the DoH request, and a dohUrl with a query string keeps it", async () => {
  const seen = [];
  const f = async (input, init) => { seen.push({ url: new URL(String(input)), signal: init.signal }); return Response.json({ Status: 0, Answer: [] }); };
  const ctrl = new AbortController();
  await dohResolver({ dohUrl: "https://dns.example-shop.com/q?ct=x", fetch: f })("a.example-shop.com", { signal: ctrl.signal });
  assert.equal(seen.length, 2);
  for (const r of seen) {
    assert.equal(r.signal, ctrl.signal);
    assert.equal(r.url.searchParams.get("ct"), "x");
    assert.equal(r.url.searchParams.get("name"), "a.example-shop.com");
    assert.ok(!r.url.href.includes("?ct=x?"));
  }
  const signals = [];
  const caller = new AbortController();
  const hang = (input, init) => { signals.push(init.signal); return new Promise(() => {}); };
  const p = safeFetch("https://a.example-shop.com/", { fetch: hang, signal: caller.signal });
  await nextTurn();
  caller.abort();
  await refused(p, "aborted");
  assert.equal(signals.length, 2);
  assert.ok(signals.every(signal => signal.aborted));
});

test("errors omit unsafe media types, URLs and option values", async () => {
  const w = world();
  for (const evil of ["<img src=x onerror=alert(1)>/x", "text/html<script>", "a b/c", "x".repeat(300) + "/y"]) {
    w.pages["https://example-shop.com/"] = () => new Response("x", { headers: { "Content-Type": evil } });
    await assert.rejects(w.get("https://example-shop.com/", { allowedContentTypes: ["application/json"] }), (e) => {
      assert.equal(e.code, "wrong_content_type");
      assert.ok(!/[<>"' ]{1}x|script|onerror|img/.test(e.message + e.reason), e.message);
      return e.reason === "other";
    });
  }
  w.pages["https://example-shop.com/"] = () => new Response("x", { headers: { "Content-Type": "image/png" } });
  await assert.rejects(w.get("https://example-shop.com/", { allowedContentTypes: ["text/html"] }), (e) => e.reason === "image/png");
  const typed = "http://<b>evil</b>.example-shop.com:99999/<script>";
  for (const run of [() => w.get(typed), () => w.get("https://example-shop.com/", { blockHosts: ["<b>x</b>"] }), () => w.get("https://example-shop.com/", { maxBytes: "<b>x</b>" })]) {
    await assert.rejects(run(), (e) => !/[<>]|evil|script/.test(e.message + e.reason));
  }
  w.pages["https://example-shop.com/"] = redirect("https://<i>evil</i>.example-shop.com:99999/", 302);
  await assert.rejects(w.get("https://example-shop.com/"), (e) => !/[<>]|evil/.test(e.message + e.reason));
});

test("failed body cancellation preserves the original error or redirect", async () => {
  const w = world();
  const url = "https://example-shop.com/";
  w.pages[url] = () => ({
    status: 500, ok: false,
    body: { cancel: async () => { throw new Error("locked"); } },
  });
  await refused(w.get(url), "http_status");
  w.pages[url] = () => ({
    status: 302, headers: new Headers({ Location: "/a" }),
    body: { cancel() { throw new Error("locked"); } },
  });
  w.pages["https://example-shop.com/a"] = html("ok");
  assert.equal((await w.get(url)).text(), "ok");
});

test("the body is cancelled when a redirect is followed and when an error is raised", async () => {
  const w = world();
  let cancelled = 0;
  const stream = () => new ReadableStream({ pull(c) { c.enqueue(new Uint8Array(10)); }, cancel() { cancelled++; } }, { highWaterMark: 0 });
  w.pages["https://example-shop.com/"] = () => new Response(stream(), { status: 302, headers: { Location: "/a" } });
  w.pages["https://example-shop.com/a"] = () => new Response(stream(), { status: 404, headers: { "Content-Type": "text/html" } });
  await refused(w.get("https://example-shop.com/"), "http_status");
  assert.equal(cancelled, 2, "redirect body and error body were both cancelled");
  w.pages["https://example-shop.com/a"] = () => new Response(stream(), { headers: { "Content-Type": "image/png" } });
  await refused(w.get("https://example-shop.com/", { allowedContentTypes: ["text/html"] }), "wrong_content_type");
  assert.equal(cancelled, 4, "wrong-type body was cancelled too");
});

test("isBlockedIp: leading-zero octets are unparseable, so blocked", () => {
  for (const ip of ["012.0.0.1", "010.1.1.1", "8.8.8.08", "00.0.0.0", "08.8.8.8", "::ffff:012.0.0.1"]) assert.equal(isBlockedIp(ip), true, ip);
  assert.equal(isBlockedIp("8.8.8.8"), false);
  assert.equal(isBlockedIp("10.0.0.1"), true);
});

test("isBlockedIp: the deprecated IPv4-compatible IPv6 form is blocked", () => {
  for (const ip of ["::8.8.8.8", "::808:808", "::1.2.3.4", "0:0:0:0:0:0:808:808", "::ffff:10.0.0.1"]) assert.equal(isBlockedIp(ip), true, ip);
  assert.equal(isBlockedIp("::ffff:8.8.8.8"), false, "a mapped public address stays allowed");
});

test("isBlockedIp distinguishes reserved ranges from adjacent public addresses", () => {
  const blocked = ["192.0.0.0", "192.0.0.255", "192.0.2.0", "192.0.2.255", "192.88.99.0", "192.88.99.255", "198.18.0.0", "198.19.0.1", "198.19.255.255",
    "198.51.100.0", "198.51.100.255", "203.0.113.0", "203.0.113.255", "100.64.0.0", "100.127.255.255", "3fff::", "3fff:fff:ffff::1", "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
    "172.16.0.0", "172.31.255.255", "169.254.0.0", "239.255.255.255", "240.0.0.1"];
  for (const ip of blocked) assert.equal(isBlockedIp(ip), true, ip);
  const open = ["192.0.1.1", "192.88.98.255", "192.88.100.0", "198.17.255.255", "198.20.0.0", "198.51.99.255", "198.51.101.0", "203.0.112.255", "203.0.114.0", "100.63.255.255", "100.128.0.0", "3fff:1000::1"];
  for (const ip of open) assert.equal(isBlockedIp(ip), false, ip);
});

test("only same-origin redirects retain sensitive headers", async () => {
  const sens = { Authorization: "Bearer s", cookie: "a=b", "PROXY-AUTHORIZATION": "Basic x", Accept: "text/html" };
  const gone = (h) => ["authorization", "cookie", "proxy-authorization"].every((k) => !Object.keys(h).some((n) => n.toLowerCase() === k));
  for (const [from, to] of [["https://example-shop.com/", "https://other-site.com/"], ["https://example-shop.com/", "http://example-shop.com/"], ["https://example-shop.com/", "https://www.example-shop.com/"], ["https://example-shop.com/", "https://example-shop.com:8443/"]]) {
    const w = world();
    w.pages[from] = redirect(to);
    w.pages[to] = html("x");
    if (to.includes(":8443")) { await refused(w.get(from, { headers: sens }), "bad_redirect"); continue; }
    await w.get(from, { headers: sens });
    assert.equal(Object.keys(w.calls[0].init.headers).length, 4);
    assert.ok(gone(w.calls[1].init.headers), `${from} -> ${to}`);
    assert.equal(w.calls[1].init.headers.Accept, "text/html");
  }
  const w = world();
  w.pages["https://example-shop.com/"] = redirect("/next");
  w.pages["https://example-shop.com/next"] = html("x");
  await w.get("https://example-shop.com/", { headers: sens });
  assert.equal(w.calls[1].init.headers.Authorization, "Bearer s");
  assert.equal(w.calls[1].init.headers.cookie, "a=b");
  assert.equal(w.calls[1].init.headers["PROXY-AUTHORIZATION"], "Basic x");
  // Returning to the first site must not restore credentials.
  const w2 = world();
  w2.pages["https://example-shop.com/"] = redirect("https://other-site.com/");
  w2.pages["https://other-site.com/"] = redirect("https://example-shop.com/back");
  w2.pages["https://example-shop.com/back"] = html("x");
  await w2.get("https://example-shop.com/", { headers: sens, maxRedirects: 3 });
  assert.ok(gone(w2.calls[2].init.headers));
});

test("status 303 is followed like the other redirect statuses", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = redirect("/done", 303);
  w.pages["https://example-shop.com/done"] = html("after");
  const r = await w.get("https://example-shop.com/");
  assert.equal(r.text(), "after");
  assert.equal(r.redirects, 1);
  w.pages["https://example-shop.com/"] = () => new Response("not a redirect", { status: 300, headers: { Location: "/done", "Content-Type": "text/html" } });
  await refused(w.get("https://example-shop.com/"), "http_status");
});

test("host length limit is 253 characters, and the top-level-domain rule holds", () => {
  const long = (n) => `${"a".repeat(63)}.${"a".repeat(63)}.${"a".repeat(63)}.${"b".repeat(n)}`;
  assert.equal(long(61).length, 253);
  assert.equal(checkHost(long(61)), null);
  assert.equal(checkHost(long(62)), "host");
  assert.equal(checkHost(`${long(61)}.`), null, "one trailing dot does not count");
  for (const h of ["example.c", "example.co-m", "example.-com", "example.com-", "example.x_y", "example.xn--", "example.c0m", "example.123", "example..com", "example.0x1f", "-example.com"]) {
    assert.notEqual(checkHost(h), null, h);
  }
  for (const h of ["example.co", "example.xn--p1ai", "example.museum", "a-b.example.com"]) assert.equal(checkHost(h), null, h);
});

test("a trailing dot on a redirect hop's host does not slip past the name checks", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = redirect("https://corp-tools.io./x");
  await refused(w.get("https://example-shop.com/", { blockHosts: ["corp-tools.io"] }), "blocked_host");
  for (const to of ["https://localhost./", "https://127.0.0.1./", "https://printer.local./", "https://metadata.google.internal./"]) {
    w.pages["https://example-shop.com/"] = redirect(to);
    await assert.rejects(w.get("https://example-shop.com/"), (e) => ["bad_redirect", "blocked_host"].includes(e.code), to);
  }
  w.lookups.length = 0;
  w.pages["https://example-shop.com/"] = redirect("https://www.example-shop.com./a");
  w.pages["https://www.example-shop.com./a"] = html("dotted ok");
  const r = await w.get("https://example-shop.com/");
  assert.equal(r.text(), "dotted ok");
  assert.deepEqual(w.lookups, ["example-shop.com", "www.example-shop.com"], "the resolver is asked for the name without the dot");
});

test("blockHosts entries are normalised, and entries that cannot be understood throw", async () => {
  for (const entry of [" corp-tools.io", "corp-tools.io ", "https://corp-tools.io", "corp-tools.io/", "*.corp-tools.io", ".corp-tools.io", "CORP-Tools.IO.", "http://corp-tools.io/path?x=1", "corp-tools.io:443"]) {
    assert.equal(checkHost("admin.corp-tools.io", [entry]), "blocked_host", entry);
    assert.equal(checkHost("corp-tools.io", [entry]), "blocked_host", entry);
  }
  assert.equal(checkHost("a.corp-tools.io", ["a.corp-tools.io:443"]), "blocked_host");
  assert.equal(checkHost("xn--bcher-kva.de", ["bücher.de"]), "blocked_host");
  assert.equal(checkHost("shop.xn--bcher-kva.de", ["Bücher.de"]), "blocked_host");
  assert.equal(checkHost("other-site.com", [" corp-tools.io "]), null);
  assert.deepEqual(normalizeBlockHosts(["*.Corp-Tools.io", "bücher.de"]), ["corp-tools.io", "xn--bcher-kva.de"]);
  const w = world();
  for (const bad of ["", "  ", "*.", "http://", "user:pw@corp-tools.io", "a b", "[::1", 5, null]) {
    await refused(w.get("https://example-shop.com/", { blockHosts: [bad] }), "bad_option");
  }
  assert.equal(w.calls.length + w.lookups.length, 0);
});

test("bad option values are refused with bad_option before any lookup or request", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = html("ok");
  const cases = {
    maxBytes: [NaN, Infinity, -1, 0, 1.5, "100", null],
    maxRedirects: [NaN, Infinity, -1, 2.5, "3", 21],
    timeoutMs: [Infinity, NaN, 0, -5, "100", null],
    maxUrlLength: [NaN, 0, "10"],
    allowedContentTypes: ["text/html", [], [""], ["texthtml"], [5], ["text/"], ["/html"], ["*/html"]],
    blockHosts: ["x.io", {}, 7],
    headers: [5, "a: b", [["a"]], ["a", "b"], { "bad name": "x" }, { a: "x\r\nEvil: 1" }, { a: {} }, new Map([["a", "b"]])],
    signal: [{}, "stop", 5],
    resolver: ["x", {}],
    fetch: [5],
    dohUrl: ["not a url", "ftp://x.example.com/", 5],
  };
  for (const [name, values] of Object.entries(cases)) {
    for (const v of values) {
      await assert.rejects(w.get("https://example-shop.com/", { [name]: v }), (e) => e instanceof SafeFetchError && e.code === "bad_option" && e.reason === name && e.message.includes(name), `${name}=${String(v)}`);
    }
  }
  for (const o of [null, "x", 5, [], true]) {
    await assert.rejects(safeFetch("https://example-shop.com/", o), (e) => e instanceof SafeFetchError && e.code === "bad_option" && e.reason === "options", String(o));
  }
  assert.equal(w.calls.length + w.lookups.length, 0);
  assert.equal((await w.get("https://example-shop.com/", { maxBytes: undefined, timeoutMs: 2 ** 31, maxRedirects: 0, allowedContentTypes: null, blockHosts: [], headers: undefined })).status, 200);
});

test("headers: a Headers object, a list of pairs and a plain object are all sent", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = html("ok");
  await w.get("https://example-shop.com/", { headers: new Headers({ "X-One": "1", Accept: "text/html" }) });
  assert.deepEqual(w.calls[0].init.headers, { "x-one": "1", accept: "text/html" });
  await w.get("https://example-shop.com/", { headers: [["X-Two", "2"], ["x-two", "3"], ["Accept", "text/plain"]] });
  assert.deepEqual(w.calls[1].init.headers, { "X-Two": "2, 3", Accept: "text/plain" });
  await w.get("https://example-shop.com/", { headers: { "X-Three": "3", Count: 4 } });
  assert.deepEqual(w.calls[2].init.headers, { "X-Three": "3", Count: "4" });
  assert.deepEqual(Object.keys(w.calls[1].init.headers).filter((k) => /^\d+$/.test(k)), []);
  w.pages["https://example-shop.com/"] = redirect("https://other-site.com/");
  w.pages["https://other-site.com/"] = html("x");
  await w.get("https://example-shop.com/", { headers: new Headers({ Authorization: "x", Cookie: "y" }) });
  assert.deepEqual(w.calls.at(-1).init.headers, {});
});

test("maxUrlLength applies to URL objects", async () => {
  const w = world();
  await refused(w.get(new URL(`https://example-shop.com/${"a".repeat(2100)}`)), "invalid_url");
  await refused(w.get(new URL("https://example-shop.com/aaaaaaaaaaaaaaaaaaaa"), { maxUrlLength: 30 }), "invalid_url");
  assert.equal(w.calls.length, 0);
});

test("host:port typed without a scheme is accepted when the port is the default one", () => {
  assert.equal(parseUrl("example.com:443").href, "https://example.com/");
  assert.equal(parseUrl("www.example.com:80/menu?x=1").href, "http://www.example.com/menu?x=1");
  assert.equal(parseUrl("example.com:443/a").href, "https://example.com/a");
  for (const bad of ["example.com:8443", "example.com:22/", "127.0.0.1:80", "localhost:443", "javascript:alert(1)", "javascript:1", "mailto:a@b.com", "file:80", "example.com:80:80", "user@example.com:443", "example.com:99999"]) {
    assert.throws(() => parseUrl(bad), SafeFetchError, bad);
  }
});

test("allowedContentTypes: */* and type/* entries work; a missing type is still refused", async () => {
  const w = world();
  w.pages["https://example-shop.com/"] = html("ok", { "Content-Type": "application/json" });
  assert.equal((await w.get("https://example-shop.com/", { allowedContentTypes: ["*/*"] })).status, 200);
  assert.equal((await w.get("https://example-shop.com/", { allowedContentTypes: ["text/html", "application/*"] })).status, 200);
  assert.equal((await w.get("https://example-shop.com/", { allowedContentTypes: [" Application/JSON; charset=x "] })).status, 200);
  await refused(w.get("https://example-shop.com/", { allowedContentTypes: ["text/*", "image/*"] }), "wrong_content_type");
  w.pages["https://example-shop.com/"] = () => new Response(new Blob(["x"]).stream());
  await refused(w.get("https://example-shop.com/", { allowedContentTypes: ["*/*"] }), "wrong_content_type");
});

test("an already cancelled request starts neither DNS nor HTTP", async () => {
  const w = world();
  await refused(w.get("https://example-shop.com/", { signal: AbortSignal.abort() }), "aborted");
  assert.deepEqual(w.lookups, []);
  assert.deepEqual(w.calls, []);
});

test("a signal without listener cleanup is rejected before any lookup", async () => {
  const w = world();
  await refused(w.get("https://example-shop.com/", {
    signal: { aborted: false, addEventListener() {} },
  }), "bad_option");
  assert.deepEqual(w.lookups, []);
});

test("a failed DNS query cancels its sibling without cancelling the caller", async () => {
  const caller = new AbortController();
  let siblingCancelled = false;
  const fetch = async (input, { signal }) => {
    if (new URL(input).searchParams.get("type") === "AAAA") return new Response(null, { status: 503 });
    return new Promise((_, reject) => {
      signal.addEventListener("abort", () => {
        siblingCancelled = true;
        reject(signal.reason);
      }, { once: true });
    });
  };
  await refused(safeFetch("https://example-shop.com/", { fetch, signal: caller.signal }), "dns_failed");
  assert.equal(siblingCancelled, true);
  assert.equal(caller.signal.aborted, false);
});

test("a late response is discarded when fetch ignores cancellation", async () => {
  const w = world();
  const caller = new AbortController();
  let respond;
  const started = new Promise((ready) => {
    w.pages["https://example-shop.com/"] = () => new Promise((resolve) => {
      respond = resolve;
      ready();
    });
  });
  const request = w.get("https://example-shop.com/", { signal: caller.signal });
  await started;
  caller.abort();
  await refused(request, "aborted");
  const late = new Response("late");
  respond(late);
  await nextTurn();
  assert.equal(late.bodyUsed, true);
});

test("response readers release their lock on completion, truncation and read failure", async () => {
  const w = world();
  const url = "https://example-shop.com/";
  for (const body of ["abc", "abcd", new ReadableStream({ start(c) { c.error(new Error("disconnected")); } })]) {
    const response = new Response(body);
    w.pages[url] = () => response;
    const request = w.get(url, { maxBytes: 3 });
    if (typeof body === "string") assert.equal((await request).text(), "abc");
    else await refused(request, "network");
    assert.equal(response.body.locked, false);
  }
});

test("aborting a pending read cancels the stream and releases the reader", async () => {
  const w = world();
  const caller = new AbortController();
  let cancelled = false;
  const body = new ReadableStream({
    pull() { caller.abort(); },
    cancel() { cancelled = true; },
  }, { highWaterMark: 0 });
  w.pages["https://example-shop.com/"] = () => new Response(body);
  await refused(w.get("https://example-shop.com/", { signal: caller.signal }), "aborted");
  assert.equal(cancelled, true);
  assert.equal(body.locked, false);
});

test("an abort during response delivery cancels the body exactly once", async () => {
  const caller = new AbortController();
  let respond;
  const fetch = () => new Promise(resolve => { respond = resolve; });
  const request = world().get("https://example-shop.com/", { fetch, signal: caller.signal });
  await nextTurn();
  let cancellations = 0;
  const body = new ReadableStream({ cancel() { cancellations++; } });
  respond(new Response(body));
  // The fetch has settled but the caller has not received the response yet.
  await Promise.resolve();
  caller.abort();
  await refused(request, "aborted");
  await nextTurn();
  assert.equal(cancellations, 1);
  assert.equal(body.locked, false);
});
