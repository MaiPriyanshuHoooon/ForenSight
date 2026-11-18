import { test } from "node:test";
import assert from "node:assert/strict";
import { pick } from "../src/next/shell/pick.js";

const S = (...v) => new Set(v);
test("plain click replaces the selection", () => assert.deepEqual([...pick(S("PAN"), "Aadhaar", {})], ["Aadhaar"]));
test("plain click on the only selected chip clears it", () => assert.equal(pick(S("PAN"), "PAN", {}).size, 0));
test("plain click on one of several selects only it", () => assert.deepEqual([...pick(S("a", "b"), "a", {})], ["a"]));
test("shift, meta and ctrl toggle in and out", () => {
  for (const k of ["shiftKey", "metaKey", "ctrlKey"]) {
    const s = pick(S("a"), "b", { [k]: true }); assert.deepEqual([...s], ["a", "b"]);
    pick(s, "a", { [k]: true }); assert.deepEqual([...s], ["b"]);
  }
});
test("all-on group: plain click isolates, re-click restores all", () => {
  const all = [0, 1, 2], s = S(...all);
  pick(s, 1, {}, all); assert.deepEqual([...s], [1]);
  pick(s, 1, {}, all); assert.deepEqual([...s].sort(), all);
});
