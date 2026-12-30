// Gateway #19: each split view's "showing X of Y" banner must describe exactly the rows THAT view
// shows, never the pre-split sub-artifact's whole-group numbers. Regression origin: a real report's
// "PII Hit" view carried 401 facts but showed a "5,000 of 13,348" banner -- the truncation record for
// the WHOLE (pre-split) sub-artifact, found by a naive (ModuleId, SubArtifact) `find()` that had no
// way to know the view in front of it was only part of that group.
import test from "node:test";
import assert from "node:assert/strict";
import { resolveTruncation } from "../src/modules/document-split.js";

const CONTENT = "crossplatform.contentextraction";
const CONTENT_SUBARTIFACT = "Document Content";

test("an analyzer's view lists document and other matches, so its banner covers both partitions", () => {
  const doc = { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Carried: 5000, Total: 13219, View: "document" };
  const t = resolveTruncation("analyzers.keywordhash", "PII Hit", [doc, { ...doc, Carried: 129, Total: 200, View: null }]);
  assert.deepEqual([t.Carried, t.Total], [5129, 13419]);
  assert.equal(resolveTruncation("analyzers.keywordhash", "PII Hit", [doc]), doc);
  assert.equal(resolveTruncation("analyzers.keywordhash", "PII Hit", []), null);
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
