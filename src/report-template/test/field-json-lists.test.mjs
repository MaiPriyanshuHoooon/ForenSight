// A correlated finding's steps and the coverage rules are JSON arrays; the facts table shows them as numbered lines.
import test from "node:test";
import assert from "node:assert/strict";
import { fieldValueFor } from "../src/modules/field-labels.js";

test("finding steps render as a numbered list, not JSON", () => {
  const steps = JSON.stringify([
    { step: "SMS received", module: "mobile.ios", act_utc: "2026-10-28T15:08:18Z", time_kind: "exact", item: "SWIGGY-S", account: null },
    { step: "Call", module: "mobile.ios", act_utc: null, time_kind: "undated", item: "+919000000000", account: "owner" },
  ]);
  assert.equal(fieldValueFor("steps", steps), "1. SMS received · 2026-10-28 15:08:18 UTC · SWIGGY-S\n2. Call · +919000000000 · owner");
});

test("coverage rules render one per line", () => {
  const rules = JSON.stringify([{ rule_id: "COR-01", name: "Drop and run", status: "not evaluable", found: 0 }, { rule_id: "COR-02", name: "Wipe", status: "evaluated", found: 2 }]);
  assert.equal(fieldValueFor("rules", rules), "1. COR-01 Drop and run: not evaluable\n2. COR-02 Wipe: evaluated (2 found)");
});

test("a value that is not the engine's shape is left as it is", () => {
  assert.equal(fieldValueFor("steps", "[1,2]"), "[1,2]");
  assert.equal(fieldValueFor("steps", "[not json"), "[not json");
  assert.equal(fieldValueFor("steps", "3 steps"), "3 steps");
});

test("each place of a value hit renders one per line", () => {
  const v = JSON.stringify([{ at: "/a/x.pdf", field: "text", page: 3, snippet: "mail a@b.c now" }, { at: "item_id 9", field: "contact_email", snippet: "a@b.c" }]);
  assert.equal(fieldValueFor("occurrences", v), "1. /a/x.pdf · text · p.3 · mail a@b.c now\n2. item_id 9 · contact_email · a@b.c");
});
