// Every severity figure is the unique-finding count the Critical Findings list uses.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
const { uniqueFindings, tierCounts } = await import("../src/next/screens/critical.js");
const { severityTier } = await import("../src/modules/theme.js");

const f = (sub, Severity, Fields = {}, extra = {}) => ({ ModuleId: "m.x", SubArtifact: sub, Severity, Fields, ...extra });
const facts = [
  f("Keyword Hit", "High", { matchedValue: "alpha", listName: "financial-crime-terms", path: "/a" }),
  f("Keyword Hit", "High", { matchedValue: "alpha", listName: "financial-crime-terms", path: "/a" }),
  f("Keyword Hit", "High", { matchedValue: "beta", listName: "financial-crime-terms", path: "/a" }),
  f("Keyword Hit", "Medium", { matchedValue: "gamma", listName: "financial-crime-terms", path: "/a" }),
  f("Keyword Hit", "Low", { matchedValue: "delta", listName: "financial-crime-terms", path: "/a" }),
  f("Downloads", null, { target_path: "/x" }),
];

test("tierCounts is the unique-finding count per tier and adds up to the list length", () => {
  const list = uniqueFindings(facts), by = tierCounts(facts);
  assert.equal(by.critical + by.high + by.medium + by.low, list.length);
  for (const t of ["critical", "high", "medium", "low"]) assert.equal(by[t], list.filter((x) => severityTier(x) === t).length, t);
});

test("identical findings merge into one, and unscored rows below High are not findings", () => {
  const list = uniqueFindings(facts);
  assert.ok(!list.includes(facts[5]));
  assert.ok(list.length <= 4);
  assert.equal(tierCounts(facts).high, 2);
  assert.equal(tierCounts([]).high, 0);
});
