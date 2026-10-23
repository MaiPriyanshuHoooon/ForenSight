// Every dashboard chart series must equal the sidebar badges (viewIndex), even when the document split moves facts and two modules share a sub-artifact name.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
const { summarizeIndex, indexFromStats } = await import("../src/modules/data.js");

const st = (ModuleId, SubArtifact, Count, Low = Count, High = 0) => ({ ModuleId, SubArtifact, Count, CompleteCount: Count + 5, Low, Medium: 0, High, Critical: 0 });
// Collected: content has 10 hits under "Hits"; the split moves 4 of them to "Document Extraction". Two modules share "Files".
const raw = indexFromStats([st("a", "Files", 7), st("a", "Hits", 3, 3), st("b", "Files", 2, 1, 1), st("c", "Hits", 10, 10)]);
const view = indexFromStats([st("a", "Files", 7), st("a", "Hits", 3, 3), st("b", "Files", 2, 1, 1), st("c", "Hits", 6, 6), st("c", "Document Extraction", 4, 4)]);
const mods = ["a", "b", "c"].map((Id) => ({ Id, DisplayName: Id.toUpperCase() }));
const sidebar = (id) => [...view.get(id).values()].reduce((n, b) => n + b.count, 0);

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
  assert.ok(labels.includes("Document Extraction"));
  assert.equal(s.factsCounts.find(([l]) => l === "Files (A)")[1], 7);
  assert.equal(s.factsCounts.find(([l]) => l === "Files (B)")[1], 2);
});

test("the collected headline still reads the raw index", () => {
  const s = summarizeIndex(raw, view, mods);
  assert.equal(s.totalCollected, (7 + 5) + (3 + 5) + (2 + 5) + (10 + 5));
});
