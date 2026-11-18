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

const M = await import("../src/next/screens/constellation-model.js");
const { PATHS } = await import("../src/next/shell/icons.js");
const { readFileSync } = await import("node:fs");

test("every module icon exists in the icon set and maps by id or name, group as fallback", () => {
  for (const [id, name] of [["crossplatform.browser", "Browser"], ["macos.persistence", "Persistence"], ["mobile.ios", "iOS"], ["x.unknown", "Zzz"], ["crossplatform.encryption", "Encryption"], ["linux.containers", "Containers"]]) assert.ok(PATHS[M.iconForModule(id, name, "system")], id);
  assert.equal(M.iconForModule("crossplatform.browser", "Browser"), "globe");
  assert.equal(M.iconForModule("q.zzz", "Zzz", "comms"), "globe");
});

test("severity filter counts rows at or above the minimum and tests facts", () => {
  const b = { count: 10, low: 4, medium: 3, high: 2, critical: 1 };
  assert.deepEqual([0, 1, 2, 3, 4].map((m) => M.atLeast(b, m)), [10, 10, 6, 3, 1]);
  assert.ok(M.passesMin({ Severity: "High" }, 3)); assert.ok(!M.passesMin({ Severity: "Medium" }, 3)); assert.ok(!M.passesMin({}, 1)); assert.ok(M.passesMin({}, 0));
});

test("search offers groups, top sub-artifacts, severities and intents on focus", () => {
  const m = layout(buildModel(app)), s = M.suggestions(m);
  assert.ok(s.groups.length >= 2); assert.equal(s.subs[0].sub, "Launch Agents"); assert.deepEqual(s.severities.map((x) => x.min), [3, 4]);
  for (const w of ["Downloads", "USB devices", "Logins", "Deleted files", "Emails", "Browser history"]) assert.ok(s.intents.some((i) => i.label === w), w);
});

test("typeahead matches names and plain-language briefs, names first, with a description", () => {
  const m = layout(buildModel(app)), briefs = { "Launch Agents": { summary: "Programs that start by themselves when a user logs in.", shows: [] }, "PII Hit": { summary: "Personal details found inside files.", shows: [] } };
  const byName = M.searchCatalog(m, briefs, "launch", (t) => ({ substring: [t], boundary: [] }));
  assert.equal(byName[0].sub, "Launch Agents"); assert.match(byName[0].desc, /start by themselves/);
  const byBrief = M.searchCatalog(m, briefs, "personal", (t) => ({ substring: [t], boundary: [] }));
  assert.equal(byBrief[0].sub, "PII Hit");
  assert.ok(M.searchCatalog(m, briefs, "logs", (t) => ({ substring: [t], boundary: [] })).some((r) => r.sub === "Launch Agents"));
  assert.deepEqual(M.searchCatalog(m, briefs, "", () => []), []);
});

test("time index keeps scored and critical series for the ruler", async () => {
  const f = (t, sev) => ({ ModuleId: "m", SubArtifact: "s", Severity: sev, Fields: { created: t } });
  const t = await buildTimeIndex([f("2024-03-04T10:00:00Z", "Low"), f("2024-03-05T10:00:00Z", "CriticalIoc"), f("2024-03-06T10:00:00Z")]);
  const s = t.series.get(keyOf("m", "s"));
  assert.equal(sumRange(s.sc, 0, t.nW), 2); assert.equal(sumRange(s.crit, 0, t.nW), 1); assert.equal(sumRange(t.sev.high, 0, t.nW), 1);
});

test("the screen carries no hard-coded palette: colours come from theme tokens", () => {
  const dir = new URL("../src/next/screens/", import.meta.url);
  for (const f of ["constellation.js", "constellation.css"]) { const src = readFileSync(new URL(f, dir), "utf8"); assert.ok(!/#f26ea1|#a02a64|#3aa99f|#a98bef|#b9a4f5|#59d3c4/i.test(src), f); }
  assert.ok(!/#[0-9a-f]{6}\b/i.test(readFileSync(new URL("constellation.css", dir), "utf8")));
});

test("a date-only column (a day) counts as the row's time, so day-level artifacts are not undated", async () => {
  const { timeField } = await import("../src/next/screens/constellation-time.js");
  assert.equal(timeField({ day_utc: "2026-03-04", total_acts: "36" }), "day_utc");
  const t = await buildTimeIndex([{ ModuleId: "m", SubArtifact: "Activity Day", Fields: { day_utc: "2025-06-01" } }]);
  assert.equal(t.dated, 1); assert.equal(t.undated, 0);
});
