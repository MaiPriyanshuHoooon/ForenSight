// Every reader accepts both the older and the current C# wording, quoted from the C# sources.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { isSuperseded, reasonText, stateLine } = await import("../src/next/shell/names.js");
const { indicatorCheck } = await import("../src/modules/phone.js");
const { shortGap } = await import("../src/modules/verdict-hero.js");
const { buildStory } = await import("../src/modules/insight-story.js");
const { criticalItems, uniqueFindings, tierCounts } = await import("../src/next/screens/critical.js");

test("supersede reads both 'covered by X which was also selected' and 'included in X.'", () => {
  for (const r of ["Not run: covered by 'Windows Live' which was also selected", "Not run: included in Windows Live."]) {
    const m = { NotRun: true, IncompleteReason: r };
    assert.equal(isSuperseded(m), true, r);
    assert.equal(reasonText(m), "Included in Windows Live", r);
    assert.equal(stateLine(m), "Not run: included in Windows Live", r);
  }
  assert.equal(isSuperseded({ NotRun: true, IncompleteReason: "Not run: not covered by the current licence." }), false);
  assert.equal(isSuperseded({ NotRun: false, IncompleteReason: "included in X." }), false);
  assert.equal(stateLine({ NotRun: true, IncompleteReason: "Not run: not covered by the current licence." }), "Not run: Not covered by the current licence.");
});

test("indicator check counts read both 'checked against N facts)' and 'N artifacts)'", () => {
  for (const unit of ["facts", "artifacts"]) {
    const fp = [{ Detail: `Phone indicators: No known indicators found (10,978 indicators from 19 files checked against 571 ${unit}). Not a statement that the phone is uncompromised.` }];
    const c = indicatorCheck(fp, []);
    assert.deepEqual([c.state, c.indicators, c.fileCount, c.factsChecked], ["clean", 10978, 19, 571], unit);
  }
});

test("analyser-gap labels read the old and new keyword and hash wording", () => {
  const label = (id) => ({ "analyzers.keywordhash": "Keyword Hits" })[id] ?? id;
  for (const [t, want] of [
    ["the keyword, PII and hash analyzer did not run", "Keyword Hits not run"],
    ["the keyword, personal-data and hash analyser did not run", "Keyword Hits not run"],
    ["the keyword and hash analyser did not run", "Keyword Hits not run"],
    ["the keyword and hash analyser failed", "Keyword Hits failed"],
    ["the keyword, PII and hash analyzer failed", "Keyword Hits failed"],
  ]) assert.equal(shortGap(t, label), want, t);
});

test("Several-signals findings drop both the old and the new title prefix", () => {
  const mk = (title) => ({ ModuleId: "analyzers.correlation", SubArtifact: "Correlated Finding", Severity: "High", Fields: { rule_id: "COR-SIGNALS-01", finding_id: "s#1", title, steps: "[]" } });
  const lines = buildStory([mk("Several signals on invoice.pdf"), mk("Several Matches on One Item — invoice.pdf")]).map((f) => f.line);
  assert.equal(lines.length, 2);
  for (const l of lines) assert.equal(l, "Several flagged artifacts on invoice.pdf");
});

test("#/critical/<i> indices are positions among the unique High and Critical findings, and the count is high plus critical", () => {
  const f = (sub, Severity, v) => ({ ModuleId: "m.x", SubArtifact: sub, Severity, Fields: { matchedValue: v, listName: "financial-crime-terms", path: "/a" } });
  const facts = [f("Keyword Hit", "Medium", "m1"), f("Keyword Hit", "High", "h1"), f("Keyword Hit", "High", "h1"), f("Keyword Hit", "CriticalIoc", "c1"), f("Keyword Hit", "Low", "l1"), f("Keyword Hit", "High", "h2")];
  const unique = uniqueFindings(facts).filter((x) => ["High", "CriticalIoc", "CriticalFde", "Critical"].includes(x.Severity)), items = criticalItems(facts), by = tierCounts(facts);
  assert.equal(items.length, by.high + by.critical);
  for (const it of items) assert.equal(unique[it.i], it.f);
  assert.equal(items[0].tier, "critical");
  assert.equal(new Set(items.map((x) => x.i)).size, items.length);
});
