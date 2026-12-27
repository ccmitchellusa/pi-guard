// SPDX-License-Identifier: MIT
// caps.js: turn and cost caps for headless delegated Pi runs (load with -e <this file>, next to pi-guard).
//
// Settings come from the Pi process environment (bin/pi-sandboxed sets them):
//   PI_CAPS_MAX_TURNS   stop after this many turns (one model response plus its tool calls); empty/<=0 = no cap
//   PI_CAPS_MAX_COST    stop once the run's cost reaches this many USD; needs a price for the model
//   PI_CAPS_PRICES      prices file (default: prices.json next to this file), USD per 1M tokens per model id
//   PI_CAPS_MODEL       the model id the run uses (for the price lookup)
// On a cap hit the run is aborted, any further tool call is blocked, and one top-level JSON line
// {"type":"delegate_cap",...} goes to stdout (out.jsonl). At shutdown a {"type":"delegate_usage",...} line
// carries the totals, which bin/pi-sandboxed can append to a CSV ledger (tools/usage-ledger.py).

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export function loadPrices(file) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")).models ?? {}; } catch { return {}; }
}

export function priceFor(prices, model) {
  const p = prices?.[model];
  if (!p || typeof p !== "object") return null;
  const n = (x) => (typeof x === "number" && Number.isFinite(x) && x >= 0 ? x : null);
  const input = n(p.input), output = n(p.output);
  if (input === null || output === null) return null;
  return { input, output, cacheRead: n(p.cacheRead) ?? input, cacheWrite: n(p.cacheWrite) ?? input };
}

export function costOf(u, price) {
  if (!price) return null;
  return ((u.input ?? 0) * price.input + (u.output ?? 0) * price.output + (u.cacheRead ?? 0) * price.cacheRead + (u.cacheWrite ?? 0) * price.cacheWrite) / 1e6;
}

export class Caps {
  constructor({ maxTurns, maxCost, price }) {
    this.maxTurns = Number(maxTurns) > 0 ? Math.floor(Number(maxTurns)) : null;
    this.maxCost = Number(maxCost) > 0 ? Number(maxCost) : null;
    this.price = price;
    this.turns = 0;
    this.usage = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0 };
    this.hit = null;
  }
  get cost() { return costOf(this.usage, this.price); }
  addUsage(u) {
    if (!u) return this.check();
    for (const k of Object.keys(this.usage)) this.usage[k] += Number(u[k] ?? 0) || 0;
    return this.check();
  }
  endTurn() { this.turns++; return this.check(); }
  check() {
    if (this.hit) return this.hit;
    if (this.maxTurns !== null && this.turns >= this.maxTurns) this.hit = { cap: "max_turns", limit: this.maxTurns, value: this.turns };
    else if (this.maxCost !== null && this.price && this.cost >= this.maxCost) this.hit = { cap: "max_cost", limit: this.maxCost, value: Number(this.cost.toFixed(6)) };
    return this.hit;
  }
  summary() {
    const c = this.cost;
    return { turns: this.turns, tokens: this.usage.totalTokens, usage: { ...this.usage }, cost_usd: c === null ? null : Number(c.toFixed(6)), priced: !!this.price, max_turns: this.maxTurns, max_cost_usd: this.maxCost };
  }
}

// Pi's JSON mode routes extension writes to process.stdout onto stderr; write to fd 1 directly so the line lands in
// out.jsonl as its own top-level event (Pi writes whole lines synchronously, so lines do not interleave).
const emit = (obj) => { try { fs.writeSync(1, JSON.stringify(obj) + "\n"); } catch { /* stdout closed */ } };

export default function (pi) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const model = process.env.PI_CAPS_MODEL ?? "";
  const price = priceFor(loadPrices(process.env.PI_CAPS_PRICES || path.join(here, "prices.json")), model);
  const caps = new Caps({ maxTurns: process.env.PI_CAPS_MAX_TURNS, maxCost: process.env.PI_CAPS_MAX_COST, price });
  let announced = false, reported = false;
  const stop = (ctx) => {
    if (announced) return;
    announced = true;
    const h = caps.hit;
    const message = h.cap === "max_turns"
      ? `delegate stopped: turn cap reached (${h.value} of ${h.limit} turns)`
      : `delegate stopped: cost cap reached (USD ${h.value} of USD ${h.limit})`;
    emit({ type: "delegate_cap", ...h, message, ...caps.summary() });
    try { ctx?.abort?.(); } catch { /* the tool_call block below still stops work */ }
  };
  pi.on("session_start", () => {
    if (caps.maxCost !== null && !price) emit({ type: "delegate_cap_notice", message: `no price for model "${model}" in prices.json: the cost cap is inactive; the turn cap still applies` });
  });
  pi.on("message_end", (event, ctx) => {
    const m = event?.message;
    if (m?.role === "assistant" && caps.addUsage(m.usage)) stop(ctx);
  });
  pi.on("turn_end", (event, ctx) => { if (caps.endTurn()) stop(ctx); });
  pi.on("tool_call", () => {
    if (!caps.hit) return undefined;
    return { block: true, terminate: true, reason: `${caps.hit.cap === "max_turns" ? "turn" : "cost"} cap reached; stop and report what is done and what is left` };
  });
  const report = () => { if (reported) return; reported = true; emit({ type: "delegate_usage", model, ...caps.summary(), capped: caps.hit?.cap ?? null }); };
  pi.on("agent_end", report);
  pi.on("session_shutdown", report);
}
