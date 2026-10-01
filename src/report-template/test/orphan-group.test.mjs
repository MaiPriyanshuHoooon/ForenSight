// Pins the orphan ordering: located rows first, then orphans grouped by numeric lost parent.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();

const { byOrphanGroup } = await import("../src/modules/facts-table.js");

const e = (name, path, parent_record, ts) => ({ ts, fact: { Fields: { path, ...(parent_record ? { parent_record } : {}), name } } });

test("located first, orphans by numeric parent, missing parent last, newest-first within a parent", () => {
  const rows = [
    e("o9", "Path unknown (parent record 9)\\a", "9", 1),
    e("none", "Path unknown (no parent record)\\b", undefined, 5),
    e("o10old", "Path unknown (parent record 10)\\c", "10", 1),
    e("loc", "Work\\r", "4", 1),
    e("o10new", "Path unknown (parent record 10)\\d", "10", 9),
  ];
  const byRecency = (a, b) => (a.ts === b.ts ? 0 : b.ts - a.ts);
  rows.sort((a, b) => byOrphanGroup(a, b) || byRecency(a, b));
  assert.deepEqual(rows.map((r) => r.fact.Fields.name), ["loc", "o9", "o10new", "o10old", "none"]);
});
