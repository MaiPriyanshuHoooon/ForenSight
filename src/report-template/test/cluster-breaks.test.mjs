// Regression pin for the "— days gap in last modified" rules that appeared between almost every
// consecutive row of Installed Applications. Every pair of rows there is dated days apart, so a
// gap-only rule made a table of one-row clusters: more rules than data, and unreadable as sessions.
//
// Pure function, no DOM — the decision of where a break goes is exactly where the defect lived.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();

const { clusterBreaks } = await import("../src/modules/facts-table.js");

const DAY = 24 * 3600 * 1000;

/** Rows newest-first, each `days` apart, all dated by the same field — the shape the table sorts to. */
function rows(count, days) {
  return Array.from({ length: count }, (_, i) => ({ ts: 1_000_000_000_000 - i * days * DAY, tsField: "last_modified_utc" }));
}

test("a run of far-apart rows draws no break at all when every cluster would be tiny", () => {
  assert.equal(clusterBreaks(rows(4, 30)).size, 0);
});

test("breaks are kept only where at least five rows sit on either side", () => {
  const entries = [...rows(6, 0.0001), ...rows(6, 0.0001).map((r) => ({ ...r, ts: r.ts - 40 * DAY }))];
  const breaks = clusterBreaks(entries);

  assert.equal(breaks.size, 1);
  assert.equal([...breaks.keys()][0], 6);
});

test("rows dated by different fields are never called a gap", () => {
  const entries = [
    ...rows(6, 0.0001),
    ...rows(6, 0.0001).map((r) => ({ ts: r.ts - 40 * DAY, tsField: "si_created_utc" })),
  ];
  assert.equal(clusterBreaks(entries).size, 0);
});

test("undated rows are ignored rather than treated as the epoch", () => {
  const entries = rows(12, 0.0001).map((r, i) => (i === 5 ? { ts: null, tsField: null } : r));
  assert.equal(clusterBreaks(entries).size, 0);
});
