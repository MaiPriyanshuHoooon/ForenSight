// Gateway #19: each split view's "showing X of Y" banner must describe exactly the rows THAT view
// shows, never the pre-split sub-artifact's whole-group numbers. Regression origin: a real report's
// "PII Hit" view carried 401 facts but showed a "5,000 of 13,348" banner -- the truncation record for
// the WHOLE (pre-split) sub-artifact, found by a naive (ModuleId, SubArtifact) `find()` that had no
// way to know the view in front of it was only part of that group.
import test from "node:test";
import assert from "node:assert/strict";

const CONTENT = "crossplatform.contentextraction";
const CONTENT_SUBARTIFACT = "Document Content";

// Mirrors main.js's resolveTruncation. Kept in the test rather than imported for the same reason as
// document-views.test.mjs's mirrored splitDocumentViews: main.js is the report entry point and pulls
// in the whole DOM-bound module graph.
function resolveTruncation(moduleId, sub, truncations) {
  if (moduleId === CONTENT && sub === "Document Extraction") {
    const docs = truncations.filter((t) => t.View === "document");
    if (docs.length === 0) return null;
    return {
      ModuleId: CONTENT,
      SubArtifact: sub,
      Carried: docs.reduce((n, t) => n + t.Carried, 0),
      Total: docs.reduce((n, t) => n + t.Total, 0),
      PerSource: null,
    };
  }
  if (moduleId === CONTENT && sub === "Files With No Findings") {
    return truncations.find((t) => t.ModuleId === CONTENT && t.View === "no-findings") ?? null;
  }
  return truncations.find((t) => t.ModuleId === moduleId && t.SubArtifact === sub && !t.View) ?? null;
}

test("an analyzer's own view reads only its non-document partition, never the document one", () => {
  const truncations = [
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 5000, Total: 13219, View: "document" },
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 129, Total: 129, View: null },
  ];
  const t = resolveTruncation("analyzers.keywordhash", "PII Hit", truncations);
  // 129 of 129 is under the cap -- ReportBudget never emits a truncation for an untrimmed partition,
  // so in practice this record wouldn't exist; this asserts the LOOKUP picks the right one when it does.
  assert.equal(t.Carried, 129);
  assert.equal(t.Total, 129);
});

test("the measured bug: a mostly-document sub-artifact leaves the analyzer view with no banner at all", () => {
  // 13,219 document hits (capped to 5,000, so trimmed) + 129 non-document hits (under the cap, so
  // ReportBudget never emits a truncation for that partition at all).
  const truncations = [
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 5000, Total: 13219, View: "document" },
  ];
  const t = resolveTruncation("analyzers.keywordhash", "PII Hit", truncations);
  // Nothing was dropped from the analyzer's OWN view (all 129 non-document hits survived), so it
  // correctly shows no banner -- unlike the old bug, where this view showed "5,000 of 13,348".
  assert.equal(t, null);
});

test("Document Extraction sums every analyzer's document partition", () => {
  const truncations = [
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 5000, Total: 13219, View: "document" },
    { ModuleId: "analyzers.keywordhash", SubArtifact: "Keyword Hit", Carried: 2000, Total: 4500, View: "document" },
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 129, Total: 129, View: null },
  ];
  const t = resolveTruncation(CONTENT, "Document Extraction", truncations);
  assert.equal(t.Carried, 7000);
  assert.equal(t.Total, 17719);
});

test("Document Extraction shows no banner when no analyzer's document partition was trimmed", () => {
  const t = resolveTruncation(CONTENT, "Document Extraction", []);
  assert.equal(t, null);
});

test("Files With No Findings reads its own no-findings partition, not the with-hits bookkeeping record", () => {
  const truncations = [
    { ModuleId: CONTENT, SubArtifact: CONTENT_SUBARTIFACT, Carried: 0, Total: 1203, View: "with-hits" },
    { ModuleId: CONTENT, SubArtifact: CONTENT_SUBARTIFACT, Carried: 5000, Total: 5000, View: "no-findings" },
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 5000, Total: 13219, View: "document" },
  ];
  const t = resolveTruncation(CONTENT, "Files With No Findings", truncations);
  assert.equal(t.View, "no-findings");
  assert.equal(t.Total, 5000);
});
