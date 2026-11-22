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

const mw = await import("../src/next/screens/malware-coverage.js");
const fpOf = (...ds) => ds.map((Detail) => ({ Detail }));

test("malware coverage reads the YARA tally, with and without identical copies (KeywordHashAnalyzerModule.cs:864, :900)", () => {
  const live = fpOf("YARA: 1,200 candidate(s) (30 byte-identical to another candidate: scanned once through it, the verdict applied to each copy's own path), 1,100 scanned, 4 matched, 1,096 scanned with no rule matched, 100 not scanned (invocation did not complete for that file), against 52 loaded rules.");
  assert.deepEqual(mw.yaraTally(live), { c: 1200, s: 1100, n: 1096, id: 30 });
  const none = fpOf("YARA: 7 candidate(s), 0 scanned, 0 matched, 0 scanned with no rule matched, 7 not scanned (no yara binary/rules on the sidecar).");
  assert.deepEqual(mw.yaraTally(none), { c: 7, s: 0, n: 0, id: 0 });
  assert.equal(mw.yaraTally(fpOf("YARA: tier skipped. No scratch folder was supplied")), null);
});

test("malware coverage reads suppression and known-good loaded lines (KeywordHashAnalyzerModule.cs:762, SidecarPaths.cs:105)", () => {
  assert.equal(mw.suppressedCount(fpOf("Keyword/Hash: known-good suppression matched 1,234 facts. No finding was raised for them; they are counted here (Known-Good Suppression).")), 1234);
  assert.equal(mw.suppressedCount(fpOf("Keyword/Hash: known-good suppression matched 1 fact. No finding")), 1);
  assert.equal(mw.suppressedCount(fpOf("nothing")), 0);
  assert.equal(mw.knownGoodLoaded(fpOf("Keyword/Hash: loaded known-good hashset 'nsrl.txt' — sha256=ab, 5 entries.")), true);
  assert.equal(mw.knownGoodLoaded(fpOf("Keyword/Hash: loaded known-bad hashset 'x.txt' — sha256=ab, 1 entry.")), false);
});

test("malware coverage scope lines and counts read each hashing-scope sentence (HighValueHashTargets.cs:100/105, FileHashProvider.cs:79/150/159, FileCategoryModule.cs:84, KeywordHashAnalyzerModule.cs:778/896)", () => {
  const fp = fpOf(
    "File Hash: high-value directory sweep covered 3 roots — /a, /b, /c — contributing 9 hash candidates beyond the catalogue's own matches (depth 4, 500 files per root). No root hit the cap.",
    "File Hash: 1,500 files were not hashed. Their extension claims a flat, text format.",
    "File Hash: 1 file was not hashed. Their extension claims a flat, text format.",
    "File Hash: big.iso was too large to hash and was not checked. '/x/big.iso' (900 bytes) exceeds the 500MB per-file hashing cap. It was not read",
    "File Hash: 2 files have a name that does not match the content. The name claims a flat format",
    "No files were hashed: a known-good hashset is present but no known-bad set is loaded, so no file was hashed",
    "Keyword/Hash: 5 files were not scanned with YARA. The YARA tier runs in Lab Mode only (full-content rule matching is too slow). Re-run with --lab",
    "Keyword/Hash: 2 files were unresolved by the hash tiers and would have been YARA candidates, but no yara binary/rules were found. YARA tier skipped.",
    "YARA: 7 candidate(s), 0 scanned, 0 matched, 0 scanned with no rule matched, 7 not scanned (no yara binary/rules on the sidecar), against 12 loaded rules.",
    "Keyword/Hash: unrelated line",
  );
  const scope = mw.scopeLines(fp);
  assert.equal(scope.length, 9);
  const c = mw.coverageScope(scope);
  assert.deepEqual([c.roots, c.unhashed, c.rules, c.capped], [3, 1500, 12, true]);
  assert.ok(c.any("no known-bad set is loaded") && c.any("lab mode only") && c.any("no yara binary/rules") && c.any("extension/content mismatch", "does not match the content"));
  assert.deepEqual(mw.coverageScope(mw.scopeLines(fpOf("File Hash: 1 file(s) was not hashed."))).unhashed, 1);
  const none = mw.coverageScope([]);
  assert.deepEqual([none.roots, none.unhashed, none.rules, none.capped, none.any("lab mode only")], [0, 0, 0, false, false]);
});
