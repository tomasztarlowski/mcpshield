// Standalone offline checks. The simulated service never sends a network request.
import assert from "node:assert/strict";
import {getAccountStatus, scanEndpoint, DEFAULT_BASE_URL} from "../node/index.js";

const target = "https://fixture.invalid/mcp";
const testKey = "fixture-authorized";
let seen = [];
globalThis.fetch = async (value, opt) => {
  const url = new URL(value);
  seen.push(url);
  assert.equal(url.origin, DEFAULT_BASE_URL);
  assert.equal(opt.redirect, "error");
  assert.ok(opt.signal);
  const auth = new Headers(opt.headers).get("authorization");
  if (url.searchParams.get("preview")) assert.equal(auth, null);
  else assert.equal(auth, "Bearer " + testKey);
  return new Response(JSON.stringify({tier: "free", status: "active"}), {status:200});
};
for (const baseUrl of ["http://fixture.invalid","https://fixture.invalid","https://mcpshield.dev.invalid",
                       "https://mcpshield.dev/extra", "https://mcpshield.dev//", "/".repeat(30000)]) {
  for (const preview of [true,false]) {
    await assert.rejects(scanEndpoint(target,{apiKey:testKey, baseUrl, preview}));
  }
  await assert.rejects(getAccountStatus({apiKey:testKey, baseUrl}));
}
await assert.rejects(getAccountStatus({apiKey:""}));
assert.equal(seen.length,0);
await scanEndpoint(target,{apiKey:testKey, preview:true});
await scanEndpoint(target,{apiKey:testKey, baseUrl:DEFAULT_BASE_URL + "/"});
assert.equal((await getAccountStatus({apiKey:testKey})).tier,"free");
assert.deepEqual(seen.map(x=>x.pathname), ["/api/v1/oracle/check","/api/v1/oracle/check","/api/v1/billing/account"]);
console.log("Official origin, preview isolation, credentials, timeout and redirect checks passed.");
