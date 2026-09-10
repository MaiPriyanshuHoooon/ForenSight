// Pins the fallback order for a table with no *_utc field at all — shell history without
// EXTENDED_HISTORY is the motivating case, where rows otherwise rendered in raw file order
// (oldest first) because the sort guard skipped entirely with nothing dated to sort by.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();

const { bySequenceDesc } = await import("../src/modules/facts-table.js");

const entry = (sequence) => ({ fact: { Fields: sequence === undefined ? {} : { sequence } } });

test("higher sequence (more recent) sorts first", () => {
  const entries = [entry("1"), entry("5"), entry("3"), entry("2"), entry("4")];
  entries.sort(bySequenceDesc);
  assert.deepEqual(entries.map((e) => e.fact.Fields.sequence), ["5", "4", "3", "2", "1"]);
});

test("a missing or non-numeric sequence on either side has no opinion (returns 0)", () => {
  assert.equal(bySequenceDesc(entry(undefined), entry("1")), 0);
  assert.equal(bySequenceDesc(entry("1"), entry("not-a-number")), 0);
});
