// The single-pass concept tally must equal the old per-concept, per-scope loops exactly, including the 40,000-fact sample cap.
import { test } from "node:test";
import assert from "node:assert/strict";
const { tallyConcepts, CONCEPT_SAMPLE } = await import("../src/next/screens/search-concepts.js");
const { expand, boundaryIncludes, CONCEPTS, HIGH_VALUE } = await import("../src/modules/smart-match.js");

const words = ["download", "usb", "login", "password", "wifi", "delete", "ssh", "chrome", "the", "x"];
const mods = ["a.one", "b.two", "c.three"];
const mk = (n) => Array.from({ length: n }, (_, i) => ({ ModuleId: mods[(i * 7 + (i >> 3)) % 3], SubArtifact: "s", Fields: { v: `${words[i % 10]} ${words[(i * 3) % 10]} Item${i}`, w: i % 4 ? null : "USB device" } }));
const blob = (f) => [f.ModuleId, f.SubArtifact, ...Object.values(f.Fields).filter((v) => v != null).map(String)].join(" ").toLowerCase();
const old = (pool, cap) => CONCEPTS.map((c) => { const set = expand(c); let n = 0; for (let i = 0; i < Math.min(pool.length, cap); i++) { const b = blob(pool[i]); if (set.substring.some((t) => b.includes(t)) || set.boundary.some((t) => boundaryIncludes(b, t))) n++; } return { c, n, hi: HIGH_VALUE.has(c) }; }).filter((x) => x.n);

test("tally equals the old loops, global and per module", async () => {
  const facts = mk(3000), got = await tallyConcepts(facts, blob, { sliceMs: 0, yieldFn: async () => {} });
  assert.deepEqual(got.get(""), old(facts, CONCEPT_SAMPLE));
  for (const m of mods) assert.deepEqual(got.get(m), old(facts.filter((f) => f.ModuleId === m), CONCEPT_SAMPLE));
  assert.ok(got.get("").length > 0);
});
