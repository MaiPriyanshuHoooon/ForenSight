// Every dashboard chart series must equal the sidebar badges (viewIndex), even when the document split moves facts and two modules share a sub-artifact name.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
const { summarizeIndex, indexFromStats } = await import("../src/modules/data.js");

const st = (ModuleId, SubArtifact, Count, Low = Count, High = 0) => ({ ModuleId, SubArtifact, Count, CompleteCount: Count + 5, Low, Medium: 0, High, Critical: 0 });
// Collected: content has 10 hits under "Hits"; the split also shows 4 of them under "Document Extraction", which totals and charts skip. Two modules share "Files".
const raw = indexFromStats([st("a", "Files", 7), st("a", "Hits", 3, 3), st("b", "Files", 2, 1, 1), st("c", "Hits", 10, 10)]);
const view = indexFromStats([st("a", "Files", 7), st("a", "Hits", 3, 3), st("b", "Files", 2, 1, 1), st("c", "Hits", 10, 10), st("c", "Document Extraction", 4, 4)]);
const mods = ["a", "b", "c"].map((Id) => ({ Id, DisplayName: Id.toUpperCase() }));
const sidebar = (id) => [...view.get(id)].reduce((n, [sub, b]) => (sub === "Document Extraction" ? n : n + b.count), 0);

test("module totals, rows, bars, severity and totals all equal the sidebar", () => {
  const s = summarizeIndex(raw, view, mods);
  assert.deepEqual(s.moduleTotals, mods.map((m) => [m.DisplayName, sidebar(m.Id)]));
  const exhibit = mods.reduce((n, m) => n + sidebar(m.Id), 0);
  assert.equal(s.totalFacts, exhibit);
  assert.equal(s.subArtifactRows.reduce((n, r) => n + r.count, 0), exhibit);
  assert.equal(s.factsCounts.reduce((n, [, c]) => n + c, 0), exhibit);
  assert.equal(s.factsCounts.length, s.subArtifactRows.length);
  assert.equal(s.severityCounts.reduce((n, [, c]) => n + c, 0), exhibit);
  const { moduleLabels, seriesByTier } = s.severityByModule;
  moduleLabels.forEach((label, i) => {
    const m = mods.find((x) => x.DisplayName === label);
    assert.equal(Object.values(seriesByTier).reduce((n, a) => n + a[i], 0), sidebar(m.Id));
  });
  assert.equal(s.subArtifactCount, 5);
});

test("a repeated sub name is split per module and labelled with it; others keep their plain name", () => {
  const s = summarizeIndex(raw, view, mods);
  const labels = s.subArtifactRows.map((r) => r.subArtifact);
  assert.equal(new Set(labels).size, labels.length);
  assert.ok(labels.includes("Files (A)") && labels.includes("Files (B)") && !labels.includes("Files"));
  assert.ok(!labels.includes("Document Extraction"));
  assert.equal(s.factsCounts.find(([l]) => l === "Files (A)")[1], 7);
  assert.equal(s.factsCounts.find(([l]) => l === "Files (B)")[1], 2);
});

test("the collected headline still reads the raw index", () => {
  const s = summarizeIndex(raw, view, mods);
  assert.equal(s.totalCollected, (7 + 5) + (3 + 5) + (2 + 5) + (10 + 5));
});

const { countCards, excludedCount } = await import("../src/next/dash/counts.js");
const fp = [{ ModuleId: "report", Detail: "System-noise drop: 1,200 fact(s) removed" }];
const byLabel = (c) => Object.fromEntries(c.map((x) => [x.label, x.value]));

test("count cards keep the chain: collected = saved; in report = saved - rows held only in facts.json", () => {
  const cards = countCards({ meta: { FactsFileFactCount: 10000, ItemsProcessed: 55 }, summary: { totalCollected: 1 }, footprint: fp, truncations: [{ Total: 700, Carried: 200 }], elapsed: "4m 02s" });
  assert.equal(excludedCount(fp), 1200);
  assert.deepEqual(cards.map((c) => c.label), ["Artifacts Collected", "Excluded as System Activity", "Artifacts in Report", "Items Examined", "Scan Time"]);
  const v = byLabel(cards);
  assert.equal(v["Artifacts Collected"], "10,000"); assert.equal(v["Artifacts in Report"], "9,500"); assert.equal(v["Scan Time"], "4m 02s");
});

test("count cards drop the figures a report did not record", () => {
  const cards = countCards({ meta: {}, summary: { totalCollected: 40 }, footprint: [], truncations: [], elapsed: "1m" });
  assert.deepEqual(cards.map((c) => c.label), ["Artifacts Collected", "Scan Time"]);
});

const { collectedTotal } = await import("../src/next/dash/counts.js");
test("collectedTotal reads the facts.json count, else the index total", () => {
  assert.equal(collectedTotal({ meta: { FactsFileFactCount: 10000 }, summary: { totalCollected: 1 } }), 10000);
  assert.equal(collectedTotal({ meta: {}, summary: { totalCollected: 40 } }), 40);
  assert.equal(collectedTotal({ meta: { FactsFileFactCount: 0 }, summary: { totalCollected: 40 } }), 0);
});
