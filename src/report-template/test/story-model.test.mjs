// Pins Story's date wording, chapter cuts, light-use folding and episode rule. Pure functions.
import { installDomStub } from "./dom-stub.mjs";
import test from "node:test";
import assert from "node:assert/strict";
installDomStub(); globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { range, span, buildChapters, foldBlocks, episodes, addDays, localDayCounts } = await import("../src/next/screens/story-model.js");

test("one day is one dated year, never X to X; ranges keep their years", () => {
  assert.equal(range("2026-10-31", "2026-10-31"), "31 Oct 2026");
  assert.equal(range("2026-10-05", "2026-10-27"), "5 – 27 Oct 2026");
  assert.equal(range("2024-11-28", "2025-01-01"), "28 Nov 2024 – 1 Jan 2025");
  assert.equal(range("2019-10-08", "2026-11-12"), "8 Oct 2019 – 12 Nov 2026");
});
test("span wording boundaries", () => {
  assert.equal(span(1), "1 day"); assert.equal(span(13), "13 days"); assert.equal(span(14), "2 weeks");
  assert.equal(span(59), "8 weeks"); assert.equal(span(60), "2 months"); assert.equal(span(729), "24 months"); assert.equal(span(730), "2 years");
});
const days = (...ks) => new Map(ks.map((k) => [k, 5]));
test("a 15-day gap splits a chapter, 14 does not", () => {
  assert.equal(buildChapters(days("2026-01-01", addDays("2026-01-01", 14))).length, 1);
  assert.equal(buildChapters(days("2026-01-01", addDays("2026-01-01", 15))).length, 2);
});
test("light-use chapters fold into one block", () => {
  const m = new Map([["2026-01-01", 2], ["2026-03-01", 2], ["2026-06-01", 50], ["2026-06-02", 50], ["2026-06-03", 50]]);
  const b = foldBlocks(buildChapters(m));
  assert.equal(b.length, 2); assert.ok(b[0].sparse && b[0].items.length === 2); assert.ok(!b[1].sparse);
});
test("an episode needs three acts within 15 minutes", () => {
  const mk = (m) => ({ m, kind: "Downloaded", name: `f${m}` });
  assert.equal(episodes([mk(10), mk(20)]).length, 0);
  assert.equal(episodes([mk(10), mk(20), mk(30)]).length, 1);
  assert.equal(episodes([mk(10), mk(40), mk(70)]).length, 0);
});
test("quarter-hour buckets move to the local day", () => {
  const q = new Array(96).fill(0); q[90] = 3; // 22:30 UTC
  const f = { Fields: { day_utc: "2026-11-10", quarter_hour_counts: q.join(",") } };
  assert.equal(localDayCounts([f], 5.5 * 3600e3).get("2026-11-11"), 3);
  assert.equal(localDayCounts([f], 0).get("2026-11-10"), 3);
});

test("story anchors its months at first use and keeps earlier acts as one counted group", async () => {
  const { anchorCounts } = await import("../src/next/screens/story-model.js");
  const { counts, pre } = anchorCounts(new Map([["2019-03-01", 4], ["2021-09-01", 5], ["2021-09-02", 2]]), { ms: Date.UTC(2021, 7, 14) });
  assert.deepEqual([...counts.keys()], ["2021-09-01", "2021-09-02"]); assert.equal(pre.acts, 4); assert.equal(pre.days, 1);
  assert.equal(anchorCounts(new Map([["2019-03-01", 4]]), null).pre, null);
});


test("a Story range route parses (earlier day first), a single day is not a range, and counts are scoped to it", async () => {
  const { parseRange, inRange, scopeCounts } = await import("../src/next/screens/story-model.js");
  assert.deepEqual(parseRange("2025-02-10..2025-05-01"), { from: "2025-02-10", to: "2025-05-01" });
  assert.deepEqual(parseRange("2025-05-01..2025-02-10"), { from: "2025-02-10", to: "2025-05-01" });
  assert.deepEqual(parseRange("2025-02-10..2025-02-10"), { from: "2025-02-10", to: "2025-02-10" });
  for (const bad of ["2025-02-10", "f", "", undefined, "2025-02-10..", "x..y"]) assert.equal(parseRange(bad), null);
  const r = parseRange("2025-02-10..2025-05-01"); assert.ok(inRange("2025-03-01", r)); assert.ok(!inRange("2025-05-02", r)); assert.ok(inRange("anything", null));
  const scoped = scopeCounts(new Map([["2025-02-09", 3], ["2025-02-10", 4], ["2025-04-30", 5], ["2025-05-02", 6]]), r);
  assert.deepEqual([...scoped.keys()], ["2025-02-10", "2025-04-30"]);
});

test("a row at 2025-03-31T20:00Z on a +05:30 target falls on 2025-04-01 in Constellation and in Story", async () => {
  const { setDisplayTimeZone, setZoneTimeDisplay } = await import("../src/modules/dom.js");
  const { buildTimeIndex } = await import("../src/next/screens/constellation-time.js");
  const { toLocal } = await import("../src/modules/correlation-ui.js");
  const { localOffset } = await import("../src/next/screens/story-model.js");
  const { dayMs } = await import("../src/next/screens/constellation-time.js");
  const iso = "2025-03-31T20:00:00Z", t = Date.parse(iso);
  assert.equal(setDisplayTimeZone("Asia/Kolkata", iso), true);
  try {
    const off = localOffset(t); assert.equal(off, 19800000);
    const x = await buildTimeIndex([{ ModuleId: "m", SubArtifact: "s", Fields: { seen_utc: iso } }], { off });
    const d = x.dtot.findIndex((n) => n > 0);
    assert.equal(new Date(dayMs(d)).toISOString().slice(0, 10), "2025-04-01"); assert.equal(new Date(toLocal(t)).toISOString().slice(0, 10), "2025-04-01");   // Story's local day key
  } finally { setZoneTimeDisplay(false); }
});
test("the newest stretch is in use at the scan only when the scan came within 14 days of its last activity", async () => {
  const { buildModel } = await import("../src/next/screens/story-model.js");
  const day = { ModuleId: "analyzers.correlation", SubArtifact: "Activity Day", Fields: { account: "a", day_utc: "2026-01-10", total_acts: "4", quarter_hour_counts: ["4", ...Array(95).fill("0")].join() } };
  assert.equal(buildModel([day], Date.parse("2026-01-20T12:00:00Z")).ongoing, true);
  assert.equal(buildModel([day], Date.parse("2026-03-01T12:00:00Z")).ongoing, false);
});
