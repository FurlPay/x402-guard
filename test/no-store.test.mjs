import test from "node:test";
import assert from "node:assert/strict";
import { noStoreHeaders } from "../dist/index.js";

for (const status of [200, 402]) {
  test(`noStoreHeaders prevents caching a ${status} response without replacing Vary`, () => {
    const headers = new Headers({ "cache-control": "public, max-age=600", Vary: "Origin" });
    for (const [name, value] of Object.entries(noStoreHeaders)) headers.set(name, value);
    const response = new Response(null, { status, headers });
    assert.equal(response.headers.get("cache-control"), "no-store, private");
    assert.equal(response.headers.get("vary"), "Origin");
  });
}
