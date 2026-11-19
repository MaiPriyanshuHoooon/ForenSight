// Common-term counts for Filter Search: one sliced pass over the facts, global and per-module together (same numbers as the old per-concept loops).
import { expand, boundaryIncludes, CONCEPTS, HIGH_VALUE } from "../../modules/smart-match.js";

export const CONCEPT_SAMPLE = 40000;   // each scope counts only its first 40,000 facts, as before
const hit = (b, set) => set.substring.some((t) => b.includes(t)) || set.boundary.some((t) => boundaryIncludes(b, t));

/** Map<scope, [{c, n, hi}]>: "" is every fact, otherwise a ModuleId; zero-count concepts are dropped. `yieldFn` runs between ~sliceMs slices. */
export async function tallyConcepts(facts, blobFor, { sliceMs = 8, yieldFn = null } = {}) {
  const sets = CONCEPTS.map((c) => expand(c)), nC = sets.length, all = new Int32Array(nC), by = new Map(), seen = new Map();
  let gSeen = 0, t0 = performance.now();
  for (const f of facts) {
    const id = f.ModuleId, s = seen.get(id) ?? 0, inG = gSeen < CONCEPT_SAMPLE, inS = s < CONCEPT_SAMPLE;
    seen.set(id, s + 1); if (inG) gSeen++;
    if (inG || inS) {
      const b = blobFor(f); let row = by.get(id); if (!row) by.set(id, (row = new Int32Array(nC)));
      for (let c = 0; c < nC; c++) if (hit(b, sets[c])) { if (inG) all[c]++; if (inS) row[c]++; }
    }
    if (yieldFn && performance.now() - t0 > sliceMs) { await yieldFn(); t0 = performance.now(); }
  }
  const fin = (row) => CONCEPTS.map((c, i) => ({ c, n: row[i], hi: HIGH_VALUE.has(c) })).filter((x) => x.n);
  const out = new Map([["", fin(all)]]); for (const [id, row] of by) out.set(id, fin(row)); return out;
}
