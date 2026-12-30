# safe-fetch

`safeFetch` makes server-side GET requests to user-supplied URLs without external dependencies. It checks redirect targets, caps the returned bytes and sets one deadline for DNS, redirects and body reads.

**Restrict outbound traffic at your firewall or proxy.** The HTTP client resolves the hostname independently and can connect to a different IP from the one `safeFetch` checked. See [Deployment](#deployment).

## Quick start

Use Node.js 20 or newer. Clone the repo or copy [src/safe-fetch.mjs](src/safe-fetch.mjs) into your project. There is no install or build step.

```js
import { safeFetch, systemResolver } from "./src/safe-fetch.mjs";

const page = await safeFetch("https://example.com/", {
  resolver: systemResolver,
  allowedContentTypes: ["text/html"],
  maxBytes: 64 * 1024,
  timeoutMs: 3000,
});

if (page.truncated) throw new Error("HTML exceeded 64 KiB");
console.log(page.status, page.url, page.bytes.length);
```

Run the [offline example](example.mjs) to see a redirect and a truncated response with no external requests.

```sh
node example.mjs
```

```text
200 https://example.com/docs
redirects=1 bytes=5 truncated=true
```

## Request behavior

`safeFetch(input, options)` accepts a string or a `URL`. Bare hostnames default to HTTPS unless the port is 80. Only HTTP on port 80 and HTTPS on port 443 are allowed.

1. Validate options and the input URL. Reject embedded credentials, IP literals and blocked hostnames.
2. Check DNS results once per hostname per call. Reject the request if any address is blocked.
3. Follow 301, 302, 303, 307 and 308 redirects manually. Check the next URL before sending a request. On an origin change, drop `Authorization`, `Cookie` and `Proxy-Authorization`. Other caller-supplied headers can cross origins. Avoid custom headers containing secrets.
4. Require a final 2xx response and check its media type if configured. Return at most `maxBytes` bytes.

The result includes the final `url`, `status`, `headers`, redirect count in `redirects`, a `Uint8Array` in `bytes`, and a `truncated` flag. Call `text()` to decode the stored bytes as UTF-8. Check `truncated` before parsing a document that needs to be complete.

### Options

| Option | Default | Behavior |
| --- | --- | --- |
| `timeoutMs` | `8000` | Total deadline in milliseconds. Positive, capped at 2,147,483,647. |
| `maxBytes` | `1572864` | Maximum bytes returned (1.5 MiB). Larger responses set `truncated` to true. |
| `maxRedirects` | `3` | Integer from 0 to 20. Set to 0 to reject redirects. |
| `maxUrlLength` | `2048` | Character limit for the initial URL. |
| `allowedContentTypes` | Unrestricted | A nonempty list such as `["text/html", "image/*"]`. Even `["*/*"]` requires a Content-Type header. |
| `blockHosts` | `[]` | Additional domains to reject, including their subdomains. |
| `headers` | `{}` | A `Headers` instance, a plain object or an array of name/value pairs. |
| `signal` | None | An `AbortSignal` for caller cancellation. |
| `resolver` | `dohResolver` | Async function that receives the hostname and `{ signal }` and returns all IPs. |
| `dohUrl` | `https://cloudflare-dns.com/dns-query` | DNS-over-HTTPS endpoint used by the default resolver. |
| `fetch` | `globalThis.fetch` | HTTP implementation for requests and the default DNS resolver. Must respect manual redirects. |

### Errors

Catch `SafeFetchError` and branch on `error.code`. The optional `reason` gives details. For `http_status`, `error.status` holds the response status.

| Stage | Codes |
| --- | --- |
| Input and policy | `bad_option`, `invalid_url`, `blocked_host` |
| DNS | `dns_failed`, `private_address` |
| Redirects | `bad_redirect`, `too_many_redirects` |
| Response | `http_status`, `wrong_content_type` |
| Transport and cancellation | `network`, `timeout`, `aborted` |

## Deployment

- The default resolver sends hostnames to Cloudflare DNS over HTTPS. On Node, use `systemResolver` for the system DNS view, especially on networks with split DNS. It loads `node:dns` on demand.
- Even with the same resolver, DNS answers can change before the connection opens. See the [OWASP SSRF prevention guide](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).
- The byte limit applies to the returned data. A stream chunk can exceed the remaining budget before the client cancels the reader. Treat response content as untrusted.
- CI runs on Node.js 20 and 24.

## Development

```sh
npm run check
```

This runs syntax checks, the offline example and the [test suite](test/safe-fetch.test.mjs). The tests inject DNS and HTTP fixtures. System resolver tests also exercise local hostname resolution.

For lower-level use, the [module](src/safe-fetch.mjs) exports `parseUrl`, `checkUrl`, `checkHost`, `normalizeBlockHosts`, `isBlockedIp`, `dohResolver`, `systemResolver`, `BLOCKED_SUFFIXES` and `defaults`.

[MIT license](LICENSE)
