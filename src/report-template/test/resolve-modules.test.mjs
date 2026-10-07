// Regression pin: a module with facts but no ModulesRun entry disappeared from the sidebar/dashboard
// entirely (crossplatform.contentextraction shipped 4,586 facts with no declared-module entry, a
// backend bookkeeping gap). resolveModules must return the union — declared modules in their
// declared order, then any undeclared-but-present module appended — never let bookkeeping hide
// collected evidence.
import test from "node:test";
import assert from "node:assert/strict";
import { resolveModules } from "../src/modules/data.js";

test("declared-only report keeps declared order", () => {
  const meta = { ModulesRun: [{ Id: "a", DisplayName: "A" }, { Id: "b", DisplayName: "B" }] };
  const index = new Map([["a", new Map()], ["b", new Map()]]);
  assert.deepEqual(resolveModules(meta, index), meta.ModulesRun);
});

test("a module with facts but no ModulesRun entry is appended, not dropped", () => {
  const meta = { ModulesRun: [{ Id: "a", DisplayName: "A" }] };
  const index = new Map([["a", new Map()], ["crossplatform.contentextraction", new Map()]]);
  const resolved = resolveModules(meta, index);
  assert.deepEqual(resolved, [
    { Id: "a", DisplayName: "A" },
    { Id: "crossplatform.contentextraction", DisplayName: "crossplatform.contentextraction" },
  ]);
});

test("no ModulesRun at all falls back to whatever has facts", () => {
  const index = new Map([["x", new Map()]]);
  assert.deepEqual(resolveModules({}, index), [{ Id: "x", DisplayName: "x" }]);
});

test("a zero-finding analyzer is dropped; an empty collector and an analyzer with findings are kept", () => {
  const meta = { ModulesRun: [{ Id: "c", DisplayName: "C" }, { Id: "z", DisplayName: "Z", IsAnalyzer: true }, { Id: "f", DisplayName: "F", IsAnalyzer: true }] };
  const index = new Map([["f", new Map()]]);
  assert.deepEqual(resolveModules(meta, index).map((m) => m.Id), ["c", "f"]);
});
