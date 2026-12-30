import assert from "node:assert/strict";
import { safeFetch } from "./src/safe-fetch.mjs";

const start = "https://example.com/";
const target = new URL("/docs", start).href;
const requests = [];

const page = await safeFetch(start, {
  maxBytes: 5,
  allowedContentTypes: ["text/plain"],
  resolver: async () => ["93.184.215.14"],
  fetch: async (url) => {
    requests.push(url);
    if (url === start) return Response.redirect(target, 302);
    if (url === target) return new Response("Hello, world!");
    throw new Error("Unexpected request");
  },
});

assert.deepEqual(requests, [start, target]);
assert.equal(page.url, target);
assert.equal(page.status, 200);
assert.equal(page.redirects, 1);
assert.equal(page.text(), "Hello");
assert.equal(page.truncated, true);

console.log(page.status, page.url);
console.log(`redirects=${page.redirects} bytes=${page.bytes.length} truncated=${page.truncated}`);
