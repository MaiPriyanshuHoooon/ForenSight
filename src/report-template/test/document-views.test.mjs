// The Document Text split: findings in one view, coverage in the other, while the analyzer still lists every match.
import test from "node:test";
import assert from "node:assert/strict";
import { splitDocumentViews } from "../src/modules/document-split.js";
import { summarizeIndex, indexFromFacts } from "../src/modules/data.js";

const CONTENT = "crossplatform.contentextraction";

const body = (path, extra = {}) => ({ ModuleId: CONTENT, Fields: { path, ...extra } });
// A hit's provenance is what decides which view it lands in, not its path: `docHit` names the
// content module as its source (found INSIDE an extracted document), `hit` names some other
// collector (found elsewhere on the system) -- exactly the `sourceModuleId` field every real
// analyzer finding carries.
const docHit = (path, kind = "pii:Email") => ({ ModuleId: "analyzers.keywordhash", Fields: { path, matchKind: kind, sourceModuleId: CONTENT } });
const hit = (path, kind = "pii:Email") => ({ ModuleId: "analyzers.keywordhash", Fields: { path, matchKind: kind, sourceModuleId: "windows.artifacts" } });

function fixture() {
  const ledger = body("/home/s/kyc/payout-ledger.xlsx");
  const encrypted = body("/home/s/secrets.7z", { extraction_error: "encrypted archive" });
  const quiet = body("/home/s/notes.txt");
  const ledgerHit = docHit("/home/s/kyc/payout-ledger.xlsx");
  const elsewhereHit = hit("/etc/shadow");
  const facts = [ledger, encrypted, quiet, ledgerHit, elsewhereHit];
  const byModule = new Map([
    [CONTENT, new Map([["Document Content", [ledger, encrypted, quiet]]])],
    ["analyzers.keywordhash", new Map([["PII Hit", [ledgerHit, elsewhereHit]]])],
  ]);
  return { facts, byModule, ledgerHit, elsewhereHit, encrypted, quiet };
}

test("findings and coverage become two views, and the flat body list is gone", () => {
  const { facts, byModule, ledgerHit, encrypted, quiet } = fixture();
  splitDocumentViews(facts, byModule);
  const subs = byModule.get(CONTENT);

  assert.deepEqual([...subs.keys()], ["Document Extraction", "Files With No Findings"]);
  assert.deepEqual(subs.get("Document Extraction"), [ledgerHit]);
  // The encrypted file and the one that matched nothing are both coverage, not findings.
  assert.deepEqual(subs.get("Files With No Findings"), [encrypted, quiet]);
});

test("the analyzer still lists every match, and a match counts once in the totals", () => {
  const { facts, byModule, ledgerHit, elsewhereHit } = fixture();
  splitDocumentViews(facts, byModule);
  assert.deepEqual(byModule.get("analyzers.keywordhash").get("PII Hit"), [ledgerHit, elsewhereHit]);
  const index = new Map([...byModule].map(([id, subs]) => [id, indexFromFacts(subs)]));
  assert.equal(summarizeIndex(index, index, [...byModule.keys()].map((Id) => ({ Id, DisplayName: Id }))).totalFacts, 4);
});

test("a document hit is recognised by provenance even when its file dropped out of the content module's own carried set", () => {
  // Simulates the measured bug: the content module's OWN sub-artifact is capped separately (e.g.
  // 5,000 of 6,203), so a real document hit can reference a path that isn't among the surviving
  // content facts. Path-membership used to misfile this hit into the analyzer's own view; provenance
  // (sourceModuleId) still gets it right.
  const surviving = body("/home/s/kept.docx");
  const droppedPathHit = docHit("/home/s/truncated-out.docx");
  const byModule = new Map([
    [CONTENT, new Map([["Document Content", [surviving]]])],
    ["analyzers.keywordhash", new Map([["PII Hit", [droppedPathHit]]])],
  ]);

  splitDocumentViews([surviving, droppedPathHit], byModule);

  assert.deepEqual(byModule.get(CONTENT).get("Document Extraction"), [droppedPathHit]);
});

test("every extracted file lands in exactly one view -- the coverage record stays complete", () => {
  const { facts, byModule } = fixture();
  const before = [...byModule.get(CONTENT).values()].flat().length;
  splitDocumentViews(facts, byModule);
  const subs = byModule.get(CONTENT);
  const coverage = subs.get("Files With No Findings") ?? [];
  const withFindings = new Set((subs.get("Document Extraction") ?? []).map((f) => f.Fields.path));

  assert.equal(coverage.length + withFindings.size, before);
});
