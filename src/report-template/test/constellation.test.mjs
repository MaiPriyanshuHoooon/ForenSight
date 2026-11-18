// Constellation model and time index: grouping, layout clearance, factTitle, weekly series.
import { test } from "node:test";
import assert from "node:assert/strict";
const { buildModel, layout, factTitle, rankFacts } = await import("../src/next/screens/constellation-model.js");
const { buildTimeIndex, keyOf, sumRange, periodLabel } = await import("../src/next/screens/constellation-time.js");

const b = (count, o = {}) => ({ count, low: 0, medium: 0, high: 0, critical: 0, ...o });
const app = {
  shown: [{ Id: "macos.persistence", DisplayName: "Persistence" }, { Id: "analyzers.keywordhash", DisplayName: "Hits" }, { Id: "x.empty", DisplayName: "Empty" }],
  index: new Map([["macos.persistence", new Map([["Launch Agents", b(5, { high: 1 })]])], ["analyzers.keywordhash", new Map([["PII Hit", b(3, { critical: 1 })]])], ["x.empty", new Map()]]),
};

test("model groups analyzers under Findings, skips empty modules and keeps the worst tier", () => {
  const m = buildModel(app);
  assert.equal(m.modules.length, 2);
  assert.equal(m.modules.find((x) => x.id === "analyzers.keywordhash").group, "findings");
  assert.equal(m.modules.find((x) => x.id === "analyzers.keywordhash").worst, "critical");
  assert.equal(m.total, 8);
});

test("layout places every node away from the device", () => {
  const m = layout(buildModel(app));
  for (const n of m.modules) { assert.ok(Math.hypot(n.x, n.y) > 100); assert.ok(n.orbs.length + n.sats.length <= n.subs.length); }
});

test("factTitle prefers a descriptive field and shortens long paths", () => {
  assert.equal(factTitle({ Fields: { name: "Dropbox" } }), "Dropbox");
  assert.equal(factTitle({ Fields: { path: "/Users/x/" + "a/".repeat(40) + "report.docx" } }), "report.docx");
});

test("rankFacts puts scored rows first and is stable", () => {
  const r = rankFacts([{ id: 1 }, { id: 2, Severity: "High" }, { id: 3, Severity: "Medium" }, { id: 4 }]);
  assert.deepEqual(r.map((f) => f.id), [2, 3, 1, 4]);
});

test("time index buckets by week, counts severity and ignores undated rows", async () => {
  const f = (t, sev) => ({ ModuleId: "m", SubArtifact: "s", Severity: sev, Fields: { created: t } });
  const t = await buildTimeIndex([f("2024-03-04T10:00:00Z", "High"), f("2024-03-05T10:00:00Z"), f("2024-09-01T00:00:00Z", "Medium"), { ModuleId: "m", SubArtifact: "s", Fields: {} }]);
  const s = t.series.get(keyOf("m", "s"));
  assert.equal(t.dated, 3); assert.equal(t.undated, 1);
  assert.equal(sumRange(s.all, 0, t.nW), 3); assert.equal(sumRange(s.high, 0, t.nW), 1); assert.equal(sumRange(s.med, 0, t.nW), 2);
  assert.match(periodLabel(t.w0, t.w1), /2024/);
});
