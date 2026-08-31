// Regression pin for the filter-chip bug: clicking any chip lit the chip up and left the table
// unchanged, across essentially every sub-module view in the report.
//
// Cause: `pickValueOf` read the derived accessor as `pick.valueOf ?? fallback`. Every plain object
// inherits `Object.prototype.valueOf`, so for a NON-derived pick — which is nearly all of them —
// the `??` never reached the fallback and handed back the inherited method. Called detached inside
// `applyFilters` it threw "Cannot convert undefined or null to object", which aborted the handler
// before it re-rendered, so the failure was completely silent in the UI.
//
// Pure function, no DOM — the accessor is exactly where the defect lived.
import test from "node:test";
import assert from "node:assert/strict";
import { pickValueOf } from "../src/modules/data.js";

test("pickValueOf on a plain pick reads the field, not Object.prototype.valueOf", () => {
  const read = pickValueOf({ field: "event", counts: [["install", 1]] });

  assert.equal(typeof read, "function");
  assert.notEqual(read, Object.prototype.valueOf);
  assert.equal(read({ Fields: { event: "install" } }), "install");
  assert.equal(read({ Fields: {} }), undefined);
  assert.equal(read({}), undefined);
});

test("pickValueOf honours a derived pick's own accessor", () => {
  const read = pickValueOf({
    field: "source_file",
    readValue: (f) => (f.Fields?.source_file ?? "").split("/").slice(0, -1).join("/"),
    counts: [],
  });

  assert.equal(read({ Fields: { source_file: "/Users/x/Library/LaunchAgents/a.plist" } }),
    "/Users/x/Library/LaunchAgents");
});

test("a filter comparison over plain picks selects the matching rows", () => {
  // The exact shape applyFilters runs: read each fact through the pick, compare to the chip value.
  const facts = [
    { Fields: { event: "install" } },
    { Fields: { event: "update" } },
    { Fields: { event: "install" } },
  ];
  const read = pickValueOf({ field: "event", counts: [] });

  assert.equal(facts.filter((f) => read(f) === "install").length, 2);
});
