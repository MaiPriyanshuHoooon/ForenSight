// Operator-directed (2026-09-11): system-noise facts are dropped from the run's output entirely,
// not just hidden behind the report's toggle. The truncation banner (facts-table.js) has to keep
// the two omissions distinct: noise-dropped facts are gone everywhere; budget-trimmed facts are
// still in facts.json. This pins the arithmetic that split depends on.
import test from "node:test";
import assert from "node:assert/strict";
import { truncationBannerCounts } from "../src/modules/data.js";

test("a pure budget trim (no noise) reports zero noiseDropped", () => {
  const counts = truncationBannerCounts({ Carried: 5000, Total: 6041, NoiseDropped: 0 });
  assert.deepEqual(counts, { noiseDropped: 0, relevant: 6041, budgetTrimmed: 1041 });
});

test("noise dropped, and the remainder still fits the exhibit cap", () => {
  // 243,549 collected, 224,752 removed as noise, 18,797 relevant, all of which fit the exhibit.
  const counts = truncationBannerCounts({ Carried: 18797, Total: 243549, NoiseDropped: 224752 });
  assert.deepEqual(counts, { noiseDropped: 224752, relevant: 18797, budgetTrimmed: 0 });
});

test("noise dropped AND the relevant remainder still exceeds the exhibit cap", () => {
  const counts = truncationBannerCounts({ Carried: 5000, Total: 100000, NoiseDropped: 80000 });
  assert.deepEqual(counts, { noiseDropped: 80000, relevant: 20000, budgetTrimmed: 15000 });
});

test("an older report with no NoiseDropped field degrades to a pure budget-trim reading", () => {
  const counts = truncationBannerCounts({ Carried: 5000, Total: 7000 });
  assert.deepEqual(counts, { noiseDropped: 0, relevant: 7000, budgetTrimmed: 2000 });
});
