// Run with: node example.mjs
// Fetches one real public page, then tries the same machine (127.0.0.1) in many spellings.
import { safeFetch, SafeFetchError } from "./src/safe-fetch.mjs";

const page = await safeFetch("iana.org", { allowedContentTypes: ["text/html"] });
const title = /<title>([^<]*)<\/title>/i.exec(page.text())?.[1]?.trim();
console.log("fetch   iana.org");
console.log(`  ok    ${page.status}  ${page.url}`);
console.log(`        title "${title}", ${page.bytes.length} bytes, ${page.redirects} redirects`);
console.log("");

console.log("fetch   one forbidden address, written eight ways");
for (const spelling of ["127.0.0.1", "2130706433", "0x7f000001", "017700000001", "127.1", "[::ffff:127.0.0.1]", "127.0.0.1.nip.io", "localhost"]) {
  try {
    await safeFetch(`http://${spelling}/`);
    console.log(`  FETCHED  ${spelling}`);
  } catch (e) {
    if (!(e instanceof SafeFetchError)) throw e;
    console.log(`  refused  ${spelling.padEnd(20)} ${e.code} (${e.reason})`);
  }
}
