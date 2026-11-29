<img src="media/hero.svg" width="100%" alt="safe-fetch: fetch a stranger's link, keep your doors shut. A real run fetches iana.org, then refuses the same forbidden address written four different ways.">

# safe-fetch

Fetch a web address that a stranger typed in, without letting them aim your server at machines they should not reach. It is one small file with no dependencies, and it runs on Cloudflare Workers, Node 20+, Deno and Bun.

Made by [XPRMTS Studio](https://xprmts.studio).

## Try it

You need [Node.js](https://nodejs.org) 20 or newer. In a terminal:

```
git clone https://github.com/TetraXP/safe-fetch
cd safe-fetch
node example.mjs
```

It fetches the front page of iana.org, then tries one forbidden address written eight ways. This is the real output from one run:

```
fetch   iana.org
  ok    200  https://www.iana.org/
        title "Internet Assigned Numbers Authority", 6253 bytes, 1 redirects

fetch   one forbidden address, written eight ways
  refused  127.0.0.1            invalid_url (ip)
  refused  2130706433           invalid_url (ip)
  refused  0x7f000001           invalid_url (ip)
  refused  017700000001         invalid_url (ip)
  refused  127.1                invalid_url (ip)
  refused  [::ffff:127.0.0.1]   invalid_url (ip)
  refused  127.0.0.1.nip.io     blocked_host (blocked_host)
  refused  localhost            invalid_url (host)
```

To use it in your own code, copy `src/safe-fetch.mjs` into your project:

```js
import { safeFetch, SafeFetchError } from "./safe-fetch.mjs";

try {
  const page = await safeFetch(whatTheUserTyped, { allowedContentTypes: ["text/html"] });
  console.log(page.status, page.url, page.text().length);
} catch (e) {
  if (e instanceof SafeFetchError) console.log(e.code, e.message); // safe to show to the user
  else throw e;
}
```

On a Node, Bun or Deno server, also pass `resolver: systemResolver`. It looks names up the same way the real connection will (see "What it does not do"):

```js
import { safeFetch, systemResolver } from "./safe-fetch.mjs";

const page = await safeFetch(whatTheUserTyped, { resolver: systemResolver });
```

## How it works

<img src="media/how.svg" width="100%" alt="How it works: check the address, check where the name leads, check every redirect hop.">

1. **It checks the address.** Only `http` and `https`, no username or password, the usual ports, and a real public site name. Numbers, `localhost` and internal names are refused before anything else happens.
2. **It checks where the name leads.** It looks the name up and refuses the request if any answer is a private address. Then it fetches the page without following redirects automatically.
3. **It checks every hop and caps the result.** Each redirect goes back through steps 1 and 2. The page type, the size and the total time are limited, and you get back at most the bytes you allowed.

## Why one address has many spellings

<img src="media/idea.svg" width="100%" alt="One forbidden address, the machine itself, written six ways: plain, as one decimal number, in hex, in octal, inside an IPv6 address, and hidden in a public name. Each is refused.">

A program that opens any address a stranger types can be tricked into opening doors that should stay shut: a home router, a company's internal pages, the place a cloud server keeps its keys. The trick is called SSRF. Checking for the text `127.0.0.1` is not enough, because the same machine can be written many ways. These are all refused (each one is run in the test suite):

| Written as | What it is |
|---|---|
| `127.0.0.1` | the machine itself |
| `2130706433` | the same address as one decimal number |
| `0x7f000001` | the same, in hex |
| `017700000001` | the same, in octal |
| `127.1` | the short form |
| `[::ffff:127.0.0.1]` | the same, inside an IPv6 address |
| `127.0.0.1.nip.io` | a public name that points at the number inside it |

The web address parser in your runtime turns most of these into plain dotted form. safe-fetch then refuses every numeric host, so it does not need to guess which spelling it is looking at. Names are checked a second time through DNS, which catches a normal-looking name that points at a private address.

## Words used here

- **SSRF** (server-side request forgery): tricking a server into fetching an address for you that you could not reach yourself.
- **DNS:** the internet's phone book. It turns a name like `iana.org` into the numeric address computers connect to.
- **DoH** (DNS over HTTPS): asking that phone book through an ordinary web request. It works on every platform that has `fetch`.
- **A and AAAA:** the two kinds of DNS answer. A is an IPv4 address (`93.184.215.14`), AAAA is an IPv6 address.
- **IP literal:** an address written as numbers instead of a name.
- **Redirect:** a site answering "go to this other address instead".
- **Loopback:** the address a machine uses to talk to itself, `127.0.0.1`.
- **Link-local:** `169.254.x.x`. Cloud servers keep their own keys at `169.254.169.254`.
- **Private address:** one reserved for home and company networks, such as `10.x.x.x` or `192.168.x.x`.

## For developers

No dependencies, no build step. One file: `src/safe-fetch.mjs`. It uses only `fetch`, `URL`, `AbortController` and streams.

### `safeFetch(input, options)`

`input` is a string or a `URL`. A string with no scheme means `https://`. A host and port with no scheme, such as `example.com:443`, works when the port is the usual one (`:80` means `http`). It resolves to:

```
{ url, status, headers, redirects, bytes, truncated, text() }
```

`url` is the final address after redirects, `bytes` is a `Uint8Array`, `truncated` is true when the page was longer than `maxBytes`, and `text()` decodes the bytes as UTF-8. Only `GET` is sent.

| Option | Default | Meaning |
|---|---|---|
| `maxRedirects` | `3` | Redirects to follow. A whole number from 0 to 20. |
| `maxBytes` | `1572864` (1.5 MB) | Bytes returned. Reading stops there. A whole number, 1 or more. |
| `timeoutMs` | `8000` | One deadline shared by DNS, every hop and the body. A number above 0. Anything above 2147483647 (about 24 days) is cut to that. |
| `allowedContentTypes` | any | A list, for example `["text/html"]`. `"text/*"` and `"*/*"` work. A missing type is refused when a list is given. |
| `blockHosts` | `[]` | A list of extra host suffixes to refuse, such as `["corp-tools.io"]`. Subdomains are refused too. Each entry is tidied first (spaces, `*.`, a leading dot, a scheme, a port, a path and non-English letters are all handled). An entry that cannot be understood throws `bad_option`. |
| `headers` | `{}` | A `Headers` object, a list of `[name, value]` pairs, or a plain object. Sent on every hop. `Authorization`, `Cookie` and `Proxy-Authorization` are dropped when a redirect changes site, including a move from `https` to `http`. |
| `signal` | none | Your own `AbortSignal`. |
| `resolver` | DNS over HTTPS | `async (host, { signal }) => string[]` returning every address. Use `systemResolver` on a server, or your own function for tests. |
| `fetch` | `globalThis.fetch` | Use it for tests or a custom client. The default resolver uses it too. |
| `dohUrl` | `https://cloudflare-dns.com/dns-query` | The DoH endpoint of the default resolver. It may already have a query string. |

Every option is checked before any lookup or request. A bad value, such as `maxBytes: NaN` or `allowedContentTypes: "text/html"`, throws `bad_option` with a sentence that names the option.

Local, internal and "name that points at the number inside it" hosts are refused by default (`BLOCKED_SUFFIXES` is exported). Your `blockHosts` are added to that list.

### Errors

Failures throw `SafeFetchError`. `error.code` is stable, `error.reason` is a short detail, and `error.message` is one plain sentence you can show to a user. It never contains text from the site you fetched or from the address that was typed. The only outside text it can show is a content type that looks like `type/subtype`, and anything else is shown as `other`. `error.status` is set for `http_status`.

| `code` | Meaning |
|---|---|
| `invalid_url` | Bad scheme, credentials, port, characters, length, or an IP literal. |
| `blocked_host` | The name is on the refused list. |
| `dns_failed` | No addresses, the resolver threw, or the DNS answer was an error, was cut short, or could not be read. |
| `private_address` | The name resolves to a private or internal address. |
| `bad_redirect` | A redirect with no usable `Location`, or to an address that fails the checks. |
| `too_many_redirects` | More redirects than `maxRedirects`. |
| `http_status` | The final answer was not 2xx. |
| `wrong_content_type` | Not in `allowedContentTypes`. |
| `timeout` | `timeoutMs` ran out. |
| `aborted` | Your `signal` fired. |
| `network` | The connection failed. |
| `bad_option` | An option has a value that is not allowed. `error.reason` is the option name. |

### Building blocks

- `checkUrl(url, blockHosts)` and `checkHost(hostname, blockHosts)` return `null` when allowed, or a reason (`scheme`, `credentials`, `port`, `host`, `ip`, `blocked_host`).
- `isBlockedIp(ip)` is true for private, loopback, link-local, CGNAT, documentation, multicast and reserved addresses, and for IPv6 forms that carry an IPv4 address. Anything it cannot parse counts as blocked.
- `parseUrl(input, options)` turns what a person typed into a clean `URL`, or throws.
- `dohResolver({ dohUrl, fetch })` is the default resolver. It fails with `dns_failed` unless the answer says "found" or "no such name".
- `systemResolver(host)` is the resolver for Node, Bun and Deno servers. It asks the machine's own DNS (`dns.promises.lookup` with `all: true`), loaded only when called, so the file still loads on Workers. Do not use it on Workers.
- `normalizeBlockHosts(list)` is the tidy-up that `blockHosts` goes through. It returns plain lower-case names, or throws `bad_option`.

### Tests

```
npm test
```

45 tests, all network mocked, run in about 0.5 seconds on Node 24. The same 45 pass under `bun test`. `npm run check` also syntax-checks the source and the example. The tests are not run on Node 20 here; the test command lists the file instead of using a pattern so that it works there. The table of hostile addresses is in [test/safe-fetch.test.mjs](test/safe-fetch.test.mjs); a new check should add a case there.

## What it does not do

- **It does not fully stop DNS tricks on its own.** There are two separate problems.
  - **Different views of DNS.** The default resolver asks a public DNS service over the internet. The real connection uses your own machine's DNS. If a name gives a public address outside and a private one inside your network (split-horizon DNS, or cloud "public" names seen from inside the network), the check passes and the connection goes to the private address. No hostile DNS server is needed for this. On Node, Bun and Deno servers, pass `resolver: systemResolver`, which asks the same DNS the connection uses. Workers have no system resolver, so there the default stays.
  - **Answers that change.** The check and the connection are two separate lookups, even with the same DNS. A hostile DNS server can answer with a public address the first time and a private one the second time, and the connection goes to the private one. This is called DNS rebinding. The web-standard `fetch` gives no way to pin the address it connects to, so this library cannot close the gap from inside. What helps:
    - **Cloudflare Workers:** the `global_fetch_strictly_public` flag is not a cure for this. The Cloudflare compatibility flags page says that with it on, "the global `fetch()` function will strictly route requests as if they were made on the public Internet". In plain words, a request to your Worker's own zone goes back through Cloudflare's front door like any request from the internet. With the flag off, the same request goes straight to the zone's origin server and skips Workers and Cloudflare security settings. The page says nothing about private address ranges. It is worth turning on for the reason it gives, but do not count on it against rebinding.
    - **Node:** run behind a network policy that blocks private ranges (a firewall or egress proxy), or connect to the address you already checked, for example with an `undici` dispatcher whose `connect.lookup` returns the checked address. Pass that client in as the `fetch` option. This library did not test that route.
    - **Deno and Bun:** use a network policy too. This library did not test any pinning route on them.
- **It tested no Cloudflare Workers run.** The code uses only APIs Workers have, and the tests run on Node and Bun. Deno is not installed on the build machine, so Deno is untested. `systemResolver` ran under Node and Bun only.
- **It does not make the page safe to use.** It limits where the request goes. What you do with the HTML is your job: do not show it to other users unescaped.
- **A whole chunk can be read before the cap applies.** The cap is checked after each chunk arrives, so memory can briefly hold one chunk past `maxBytes` (the extra bytes are cut from the result).
- **It sends `GET` only,** and follows no cookies or login flows.
- **The refused-names list is short.** It covers local and internal names and common "number in the name" services. Add your own domains with `blockHosts`.
- **Default DNS goes to Cloudflare's resolver.** That service sees the names you look up. Use `resolver` or `dohUrl` to change it.

## Licence

[MIT](LICENSE). Use it, change it, ship it.
