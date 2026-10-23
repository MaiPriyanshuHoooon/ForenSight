// Pins per-column filter logic: kind inference, each filter kind, AND with search, clear-all.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();

const { inferColumn, newColumnState, isActive, cellPasses, rowPasses, sortRows } = await import("../src/modules/column-filters.js");

test("kind inference: time, number, choice (<=12 distinct), text, blank", () => {
  assert.equal(inferColumn(["2026-01-02T03:04:05Z", "", null, "2026-02-01T00:00:00Z"]).kind, "time");
  assert.equal(inferColumn(["1", 22, "-3.5"]).kind, "number");
  const c = inferColumn(["b", "a", "b", "c"]);
  assert.equal(c.kind, "choice");
  assert.deepEqual(c.choices, [["b", 2], ["a", 1], ["c", 1]]);
  assert.equal(inferColumn(Array.from({ length: 13 }, (_, i) => `/p/${i}`)).kind, "text");
  assert.equal(inferColumn(Array.from({ length: 12 }, (_, i) => `/p/${i}`)).kind, "choice");
  assert.equal(inferColumn(["", null, undefined]), null);
  assert.equal(inferColumn(["1", "x"]).kind, "choice");
});

test("time range keeps in-range, drops undated when a bound is set", () => {
  const s = { ...newColumnState(), from: Date.parse("2026-01-10T00:00:00Z"), to: Date.parse("2026-01-20T00:00:00Z") };
  assert.ok(cellPasses("time", s, "2026-01-15T00:00:00Z"));
  assert.ok(!cellPasses("time", s, "2026-01-21T00:00:00Z"));
  assert.ok(!cellPasses("time", s, ""));
  assert.ok(cellPasses("time", newColumnState(), ""));
});

test("number min/max", () => {
  const s = { ...newColumnState(), min: 5, max: 10 };
  assert.deepEqual(["4", "5", 7, "10", "11", "x"].map((v) => cellPasses("number", s, v)), [false, true, true, true, false, false]);
});

test("choice ticks are OR within a column; empty selection passes all", () => {
  const s = newColumnState();
  assert.ok(cellPasses("choice", s, "zzz"));
  s.sel.add("a"); s.sel.add("c");
  assert.deepEqual(["a", "b", "c"].map((v) => cellPasses("choice", s, v)), [true, false, true]);
});

test("text contains / excludes are case-insensitive via lowercased state", () => {
  const s = { ...newColumnState(), has: "docs", not: "tmp" };
  assert.ok(cellPasses("text", s, "C:\\Users\\X\\Docs\\a.txt"));
  assert.ok(!cellPasses("text", s, "C:\\Docs\\tmp\\a"));
  assert.ok(!cellPasses("text", s, ""));
});

test("columns AND together and with search; clear-all restores everything", () => {
  const rows = [
    { name: "alpha", size: "5", kind: "x" }, { name: "beta", size: "50", kind: "x" },
    { name: "alpha2", size: "50", kind: "y" },
  ].map((Fields) => ({ fact: { Fields } }));
  const size = { kind: "number", state: { ...newColumnState(), min: 10 } };
  const kd = { kind: "choice", state: newColumnState() };
  kd.state.sel.add("x");
  const active = new Map([["size", size], ["kind", kd]]);
  const search = (e) => e.fact.Fields.name.includes("a"); // stands in for the table search box
  const hit = rows.filter((e) => search(e) && rowPasses(e.fact.Fields, active));
  assert.deepEqual(hit.map((e) => e.fact.Fields.name), ["beta"]);
  Object.assign(size.state, newColumnState()); kd.state.sel.clear();
  const live = new Map([...active].filter(([, f]) => isActive(f.kind, f.state)));
  assert.equal(live.size, 0);
  assert.equal(rows.filter((e) => rowPasses(e.fact.Fields, live)).length, 3);
});

test("sort: numeric not lexical, blanks last either way, stable", () => {
  const mk = (v) => ({ fact: { Fields: { n: v } } });
  const rows = [mk("10"), mk(""), mk("9"), mk("10")];
  assert.deepEqual(sortRows(rows, "n", "number", "asc").map((e) => e.fact.Fields.n), ["9", "10", "10", ""]);
  assert.deepEqual(sortRows(rows, "n", "number", "desc").map((e) => e.fact.Fields.n), ["10", "10", "9", ""]);
  const t = [mk("2026-01-01T00:00:00Z"), mk("2026-03-01T00:00:00Z")];
  assert.equal(sortRows(t, "n", "time", "desc")[0].fact.Fields.n, "2026-03-01T00:00:00Z");
});

test("choice and text use the decoded display value", () => {
  const disp = (v) => ({ t: "Yes", f: "No" })[v] ?? v;
  const c = inferColumn(["t", "f", "t"], disp);
  assert.deepEqual(c.choices, [["Yes", 2], ["No", 1]]);
  const s = newColumnState(); s.sel.add("Yes");
  assert.ok(cellPasses("choice", s, "t", disp));
  assert.ok(!cellPasses("choice", s, "f", disp));
  assert.ok(cellPasses("text", { ...newColumnState(), has: "yes" }, "t", disp));
});
