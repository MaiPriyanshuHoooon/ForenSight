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
  const t = await buildTimeIndex([f("2024-03-04T10:00:00Z", "High"), f("2024-03-05T10:00:00Z"), f("2024-09-10T00:00:00Z", "Medium"), { ModuleId: "m", SubArtifact: "s", Fields: {} }]);
  const s = t.series.get(keyOf("m", "s"));
  assert.equal(t.dated, 3); assert.equal(t.undated, 1);
  assert.equal(sumRange(s.all, 0, t.nW), 3); assert.equal(sumRange(s.high, 0, t.nW), 1); assert.equal(sumRange(s.med, 0, t.nW), 2);
  assert.match(periodLabel(t.w0, t.w1), /2024/);
});

const M = await import("../src/next/screens/constellation-model.js");
const { PATHS } = await import("../src/next/shell/icons.js");
const { readFileSync } = await import("node:fs");

test("layout gives each investigator group its own separated cluster", () => {
  const b3 = (c) => ({ count: c, low: 0, medium: 0, high: 0, critical: 0 });
  const m = layout(buildModel({ shown: ["macos.persistence", "analyzers.keywordhash", "crossplatform.browser"].map((Id) => ({ Id, DisplayName: Id })), index: new Map([["macos.persistence", new Map([["Launch Agents", b3(5)]])], ["analyzers.keywordhash", new Map([["PII Hit", b3(3)]])], ["crossplatform.browser", new Map([["Browsing History", b3(9)]])]]) }), 1.5);
  assert.ok(m.hubs.length >= 2);
  for (const h of m.hubs) for (const x of h.modules) assert.ok(Math.hypot(x.x - h.cx, x.y - h.cy) < 420);
  for (let i = 0; i < m.hubs.length; i++) for (let j = i + 1; j < m.hubs.length; j++) assert.ok(Math.hypot(m.hubs[i].cx - m.hubs[j].cx, m.hubs[i].cy - m.hubs[j].cy) > 600);
});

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

test("the screen carries no hard-coded colours: everything comes from theme tokens", () => {
  const dir = new URL("../src/next/screens/", import.meta.url), bad = /#[0-9a-f]{3,8}\b|rgba?\(\s*\d/i;
  for (const f of ["constellation.js", "constellation.css", "constellation-detail.js", "constellation-sim.js", "constellation-model.js", "constellation-time.js", "first-use.js"]) assert.ok(!bad.test(readFileSync(new URL(f, dir), "utf8").replace(/\/\*[\s\S]*?\*\//g, "")), f);
});
test("a date-only column (a day) counts as the row's time, so day-level artifacts are not undated", async () => {
  const { timeField } = await import("../src/next/screens/constellation-time.js");
  assert.equal(timeField({ day_utc: "2026-03-04", total_acts: "36" }), "day_utc");
  const t = await buildTimeIndex([{ ModuleId: "m", SubArtifact: "Activity Day", Fields: { day_utc: "2025-06-01" } }]);
  assert.equal(t.dated, 1); assert.equal(t.undated, 0);
});

test("sub-artifact icons: name rule, then archetype, then the module icon; all exist in the icon set", () => {
  assert.equal(M.iconForSub("Browsing History", "doc"), "globe");
  assert.equal(M.iconForSub("Totally Unknown Thing", "cpu"), "cpu");
  for (const s of ["Launch Agents", "PII Hit", "Shell Command History", "USB Devices", "Document Extraction", "Qqq"]) assert.ok(PATHS[M.iconForSub(s, "doc")], s);
});

test("year rows: newest first, named months inside the range only, empty interior years stay as 0 rows", async () => {
  const { yearRows } = await import("../src/next/screens/constellation-time.js");
  const f = (t, sev) => ({ ModuleId: "m", SubArtifact: "s", Severity: sev, Fields: { created: t } });
  const t = await buildTimeIndex([f("2019-03-05T10:00:00Z", "High"), f("2019-03-06T10:00:00Z"), f("2024-09-10T00:00:00Z"), f("2024-09-11T00:00:00Z", "Medium"), f("2023-01-10T00:00:00Z")]);
  t.w0 = t.total.findIndex((v) => v > 0); t.w1 = t.nW - 1 - [...t.total].reverse().findIndex((v) => v > 0);
  const rows = yearRows(t), y24 = rows[0], y19 = rows.find((r) => r.label === "2019");
  assert.equal(y24.label, "2024"); assert.equal(y24.months.find((m) => m.label === "September").tot, 2);
  assert.ok(!rows.some((r) => r.kind === "gap")); assert.equal(rows.find((r) => r.label === "2021").tot, 0);
  assert.equal(y19.tot, 2); assert.equal(y19.high, 1); assert.equal(y19.months[0].label, "March");
});

test("first use is the earliest plausible install or account date, with its source named; earlier-dated rows stay as evidence", async () => {
  const { findFirstUse, monthYear } = await import("../src/next/screens/first-use.js");
  const facts = [{ ModuleId: "crossplatform.osmetrics", SubArtifact: "OS Install Info", Fields: { install_date_utc: "2021-08-14T10:13:15Z", install_date_source: "/var/db/.AppleSetupDone" } }, { SubArtifact: "User Accounts", Fields: { account_creation: "2021-09-01T00:00:00Z" } }, { SubArtifact: "OS Install Info", Fields: { install_date_utc: "1970-01-01T00:00:00Z" } }];
  const fu = findFirstUse(facts); assert.equal(monthYear(fu.ms), "Aug 2021"); assert.match(fu.source, /OS install date.*AppleSetupDone/);
  assert.equal(findFirstUse([{ SubArtifact: "Browsing History", Fields: {} }]), null);
  const f = (t) => ({ ModuleId: "m", SubArtifact: "s", Fields: { created: t } });
  const t = await buildTimeIndex([f("2019-05-01T00:00:00Z"), f("2021-08-20T00:00:00Z"), f("2022-01-02T00:00:00Z")], { firstUse: fu.ms });
  assert.equal(t.pre.total, 1); assert.equal(sumRange(t.total, 0, t.nW), 2); assert.equal(new Date(Date.UTC(1995, 0, 2) + t.w0 * 604800000).getUTCFullYear(), 2021);
});

test("the sim keeps nodes near home, holds a dropped node, its children follow, and it stops ticking once settled", async () => {
  const { createSim } = await import("../src/next/screens/constellation-sim.js");
  const b2 = (c) => ({ count: c, low: 0, medium: 0, high: 0, critical: 0 });
  const m = layout(buildModel({ shown: [{ Id: "a", DisplayName: "A" }, { Id: "b", DisplayName: "B" }], index: new Map([["a", new Map([["S1", b2(5)], ["S2", b2(4)]])], ["b", new Map([["S3", b2(3)]])]]) }), 1.5);
  const sim = createSim(m), start = sim.nodes.map((n) => [n.x, n.y]);
  for (let i = 0; i < 400; i++) sim.step(16);
  assert.ok(sim.nodes.every((n, i) => Math.hypot(n.x - start[i][0], n.y - start[i][1]) < 40));
  const mod = m.modules[0], o = mod.orbs[0], d0 = Math.hypot(o.x - mod.x, o.y - mod.y);
  sim.pin(mod, mod.x + 250, mod.y); sim.boost(); for (let i = 0; i < 300; i++) sim.step(16);
  assert.equal(mod.fx, mod.x); assert.ok(Math.abs(Math.hypot(o.x - mod.x, o.y - mod.y) - d0) < d0 * 0.6);
  for (let i = 0; i < 900; i++) sim.step(); assert.equal(sim.step(), false); assert.equal(sim.active, false);   // settled: it stops ticking
});
