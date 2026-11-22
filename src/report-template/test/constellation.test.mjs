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

test("the rail gives each year a share of its height proportional to its days, partial first and current years included", async () => {
  const { yearSpans, dayIndex } = await import("../src/next/screens/constellation-time.js");
  const T = { d0: dayIndex(2021, 7, 14), d1: dayIndex(2026, 10, 18) };
  const ys = yearSpans(T), total = T.d1 - T.d0 + 1;
  assert.deepEqual(ys.map((y) => y.yr), [2021, 2022, 2023, 2024, 2025, 2026]);
  assert.equal(ys[0].days, 140); assert.equal(ys[1].days, 365); assert.equal(ys[3].days, 366); assert.equal(ys[5].days, 322);   // Aug 14 to Dec 31 2021, 2024 leap, Jan 1 to Nov 18 2026
  assert.ok(Math.abs(ys.reduce((a, y) => a + y.share, 0) - 1) < 1e-9);
  for (const y of ys) assert.ok(Math.abs(y.share - y.days / total) < 1e-9);
  assert.ok(ys[0].share < ys[1].share && ys[5].share < ys[1].share);
});

test("selecting in the calendar: a day, a month, a dragged range and shift-extension become the period; the whole span is All time", async () => {
  const { dayIndex, monthSpan, yearSpan, rangeOf, extendPeriod, normalizePeriod, describePeriod, monthGrid } = await import("../src/next/screens/constellation-time.js");
  const T = { d0: dayIndex(2021, 7, 14), d1: dayIndex(2026, 10, 18), dtot: new Int32Array(20000), dsev: { med: new Int32Array(20000), high: new Int32Array(20000), crit: new Int32Array(20000) } };
  const day = dayIndex(2025, 2, 12);
  assert.deepEqual(rangeOf(day, day), { d0: day, d1: day }); assert.equal(describePeriod(T, rangeOf(day, day)), "12 March 2025");
  const mar = monthSpan(T, 2025, 2); assert.equal(describePeriod(T, mar), "March 2025"); assert.equal(mar.d1 - mar.d0, 30);
  assert.deepEqual(monthSpan(T, 2021, 7), { d0: T.d0, d1: dayIndex(2021, 7, 31) });   // August 2021 starts at first use
  assert.equal(monthSpan(T, 2021, 6), null); assert.equal(monthSpan(T, 2026, 11), null);   // nothing before first use or after today
  const drag = rangeOf(dayIndex(2025, 4, 20), dayIndex(2025, 2, 28)); assert.deepEqual(drag, { d0: dayIndex(2025, 2, 28), d1: dayIndex(2025, 4, 20) });   // across months, either direction
  assert.deepEqual(extendPeriod(mar, rangeOf(dayIndex(2025, 5, 3), dayIndex(2025, 5, 3))), { d0: mar.d0, d1: dayIndex(2025, 5, 3) });
  assert.equal(describePeriod(T, yearSpan(T, 2024)), "2024");
  assert.equal(normalizePeriod(T, { d0: T.d0, d1: T.d1 }), null); assert.notEqual(normalizePeriod(T, yearSpan(T, 2025)), null);
  const g = monthGrid(T, 2025, 2); assert.equal(g.offset, 5); assert.equal(g.days.length, 31); assert.equal(g.rows, 6);   // March 2025 starts on a Saturday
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

test("the sim floats nodes slowly around home while drifting and never wanders off; dragging the core carries the whole graph", async () => {
  const { createSim } = await import("../src/next/screens/constellation-sim.js");
  const b2 = (c) => ({ count: c, low: 0, medium: 0, high: 0, critical: 0 });
  const m = layout(buildModel({ shown: [{ Id: "a", DisplayName: "A" }, { Id: "b", DisplayName: "B" }], index: new Map([["a", new Map([["S1", b2(5)], ["S2", b2(4)]])], ["b", new Map([["S3", b2(3)]])]]) }), 1.5);
  const sim = createSim(m), start = sim.nodes.map((n) => [n.x, n.y]);
  for (let i = 0; i < 600; i++) assert.equal(sim.step(33, true), true);   // drifting keeps ticking
  const mv = sim.nodes.map((n, i) => Math.hypot(n.x - start[i][0], n.y - start[i][1]));
  assert.ok(Math.max(...mv) > 0.5 && Math.max(...mv) < 30);
  const mod = m.modules[0], before = [mod.x, mod.y]; sim.pin(sim.core, 200, 120);
  for (let i = 0; i < 400; i++) sim.step(33, true);
  assert.equal(sim.core.fx, 200); assert.ok(Math.hypot(mod.x - before[0] - 200, mod.y - before[1] - 120) < 40);
  sim.reset(); assert.equal(sim.core.fx, null);
});

test("sub-artifacts sit far enough from their module for big badges", () => {
  const b2 = (c) => ({ count: c, low: 0, medium: 0, high: 0, critical: 0 });
  const m = layout(buildModel({ shown: [{ Id: "a", DisplayName: "A" }], index: new Map([["a", new Map([["S1", b2(5)], ["S2", b2(4)], ["S3", b2(4)]])]]) }), 1.5);
  for (const o of m.modules[0].orbs) assert.ok(Math.hypot(o.x - m.modules[0].x, o.y - m.modules[0].y) >= m.modules[0].r + 80);
});

test("dragging a module ripples softly through the other modules, which settle back; the dropped node stays pinned", async () => {
  const { createSim } = await import("../src/next/screens/constellation-sim.js");
  const b2 = (c) => ({ count: c, low: 0, medium: 0, high: 0, critical: 0 });
  const m = layout(buildModel({ shown: ["a", "b", "c"].map((Id) => ({ Id, DisplayName: Id })), index: new Map(["a", "b", "c"].map((id, i) => [id, new Map([["S" + i, b2(5)], ["T" + i, b2(4)]])])) }), 1.5);
  const sim = createSim(m); for (let i = 0; i < 300; i++) sim.step();
  const [d, near, far] = [...m.modules].sort((x, y) => Math.hypot(x.x, x.y) - Math.hypot(y.x, y.y)), hn = [near.x, near.y], hf = [far.x, far.y];
  const dir = [near.x - d.x, near.y - d.y], L = Math.hypot(...dir) || 1;
  let peakNear = 0, peakFar = 0;
  for (let i = 0; i < 40; i++) { sim.pin(d, d.x + (dir[0] / L) * 1.5, d.y + (dir[1] / L) * 1.5); sim.step(); peakNear = Math.max(peakNear, Math.hypot(near.x - hn[0], near.y - hn[1])); peakFar = Math.max(peakFar, Math.hypot(far.x - hf[0], far.y - hf[1])); }
  assert.ok(peakNear > 1); assert.ok(peakNear > peakFar);   // the neighbour moves, the far node barely does
  const pinned = [d.x, d.y]; sim.endDrag(); for (let i = 0; i < 700; i++) sim.step();
  assert.ok(Math.hypot(near.x - hn[0], near.y - hn[1]) < peakNear);   // it settles back toward home
  assert.deepEqual([d.x, d.y], pinned); assert.equal(d.fx, d.x);
});

test("a period includes undated rows and only in-range dated rows, and counts agree", async () => {
  const { inPeriod, tierCount, dayIndex, emptyText } = await import("../src/next/screens/constellation-time.js");
  const f = (t) => ({ ModuleId: "m", SubArtifact: "s", Fields: { created: t } });
  const rows = [f("2024-03-04T10:00:00Z"), f("2023-01-04T10:00:00Z"), f("0001-01-01T00:00:00Z"), f("garbage"), { ModuleId: "m", SubArtifact: "s", Fields: {} }];
  const T = await buildTimeIndex(rows), key = keyOf("m", "s"), period = { d0: dayIndex(2024, 0, 1), d1: dayIndex(2024, 11, 31) };
  const kept = rows.filter((r) => inPeriod(T, key, r, period));
  assert.equal(kept.length, 4);   // 1 dated in 2024 + 3 undated
  assert.ok(!kept.includes(rows[1]));
  const count = sumRange(T.dser.get(key).all, period.d0, period.d1) + tierCount((k) => T.und.get(key)[k], 0);
  assert.equal(count, kept.length);
  assert.equal(rows.every((r) => inPeriod(T, key, r, null)), true);
  assert.equal(emptyText("artifacts", 0, period), "No artifacts in the selected period.");
  assert.equal(emptyText("artifacts", 2, null), "No artifacts at this severity.");
  assert.equal(emptyText("artifacts", 0, null), "No artifacts recorded.");
});
