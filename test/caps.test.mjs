// SPDX-License-Identifier: MIT
// Unit tests for caps.js. Run: node --test test/caps.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { Caps, priceFor, costOf } from "../caps.js";

const P = { m: { input: 1, output: 2 } };

test("turn cap hits at the limit", () => {
  const c = new Caps({ maxTurns: 2, maxCost: "", price: null });
  assert.equal(c.endTurn(), null);
  assert.deepEqual(c.endTurn(), { cap: "max_turns", limit: 2, value: 2 });
});
test("no caps when unset or non-positive", () => {
  const c = new Caps({ maxTurns: "", maxCost: "0", price: priceFor(P, "m") });
  for (let i = 0; i < 50; i++) c.endTurn();
  assert.equal(c.addUsage({ input: 1e9, output: 1e9 }), null);
});
test("cost cap uses the prices file", () => {
  const c = new Caps({ maxTurns: 99, maxCost: 3, price: priceFor(P, "m") });
  assert.equal(c.addUsage({ input: 500000, output: 500000, totalTokens: 1e6 }), null); // 0.5 + 1.0 = 1.5
  const h = c.addUsage({ input: 500000, output: 500000, totalTokens: 1e6 });             // 3.0
  assert.equal(h.cap, "max_cost"); assert.equal(c.summary().cost_usd, 3); assert.equal(c.summary().tokens, 2e6);
});
test("unknown price: cost cap inactive, turn cap still works", () => {
  assert.equal(priceFor({ m: null }, "m"), null);
  assert.equal(priceFor({}, "x"), null);
  const c = new Caps({ maxTurns: 1, maxCost: 0.01, price: null });
  assert.equal(c.addUsage({ input: 1e9, output: 1e9 }), null);
  assert.equal(c.summary().cost_usd, null);
  assert.equal(c.endTurn().cap, "max_turns");
});
test("cache tokens default to the input price", () => {
  assert.equal(costOf({ cacheRead: 1e6, cacheWrite: 1e6 }, priceFor(P, "m")), 2);
});
test("cap sticks once hit", () => {
  const c = new Caps({ maxTurns: 1, maxCost: "", price: null });
  c.endTurn(); assert.equal(c.endTurn().value, 1);
});
