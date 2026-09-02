// The Document Text split: findings in one view, coverage in the other, and an analyzer that no
// longer repeats what the findings view already shows.
import test from "node:test";
import assert from "node:assert/strict";

const CONTENT = "crossplatform.contentextraction";

// Mirrors main.js's splitDocumentViews. Kept in the test rather than exported because main.js is the
// report's entry point and importing it pulls in the whole DOM-bound module graph.
function splitDocumentViews(facts, factsByModule) {
  const contentSubs = factsByModule.get(CONTENT);
  if (!contentSubs) return;
  const contentFacts = [...contentSubs.values()].flat();
  const contentPaths = new Set(contentFacts.map((f) => f.Fields?.path).filter(Boolean));
  const hits = facts.filter((f) => {
    const fields = f.Fields ?? {};
    return fields.matchKind && fields.path && contentPaths.has(fields.path);
  });
  const pathsWithHits = new Set(hits.map((f) => f.Fields.path));
  const promoted = new Set(hits);
  for (const [moduleId, subs] of factsByModule) {
    if (moduleId === CONTENT) continue;
    for (const [sub, list] of [...subs]) {
      const remaining = list.filter((f) => !promoted.has(f));
      if (remaining.length === list.length) continue;
      if (remaining.length === 0) subs.delete(sub);
      else subs.set(sub, remaining);
    }
    if (subs.size === 0) factsByModule.delete(moduleId);
  }
  const noFindings = contentFacts.filter((f) => !pathsWithHits.has(f.Fields?.path));
  contentSubs.clear();
  if (hits.length > 0) contentSubs.set("Document Extraction", hits);
  if (noFindings.length > 0) contentSubs.set("Files With No Findings", noFindings);
  if (contentSubs.size === 0) factsByModule.delete(CONTENT);
}

const body = (path, extra = {}) => ({ ModuleId: CONTENT, Fields: { path, ...extra } });
const hit = (path, kind = "pii:Email") => ({ ModuleId: "analyzers.keywordhash", Fields: { path, matchKind: kind } });

function fixture() {
  const ledger = body("/home/s/kyc/payout-ledger.xlsx");
  const encrypted = body("/home/s/secrets.7z", { extraction_error: "encrypted archive" });
  const quiet = body("/home/s/notes.txt");
  const ledgerHit = hit("/home/s/kyc/payout-ledger.xlsx");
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

test("a hit shown under Document Extraction is not repeated by the analyzer", () => {
  const { facts, byModule, elsewhereHit } = fixture();
  splitDocumentViews(facts, byModule);

  // Only the hit found OUTSIDE an extracted document survives in the analyzer's own view.
  assert.deepEqual(byModule.get("analyzers.keywordhash").get("PII Hit"), [elsewhereHit]);
});

test("an analyzer view whose every hit was promoted disappears rather than rendering empty", () => {
  const doc = body("/home/s/a.docx");
  const only = hit("/home/s/a.docx");
  const byModule = new Map([
    [CONTENT, new Map([["Document Content", [doc]]])],
    ["analyzers.keywordhash", new Map([["PII Hit", [only]]])],
  ]);

  splitDocumentViews([doc, only], byModule);

  assert.equal(byModule.has("analyzers.keywordhash"), false);
  assert.deepEqual([...byModule.get(CONTENT).keys()], ["Document Extraction"]);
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
