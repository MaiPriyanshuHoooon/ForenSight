// Pins the display-level hit merge: one row per kind and value across sources, strongest headline, Found In lists every source.
import { installDomStub } from "./dom-stub.mjs";
import test from "node:test";
import assert from "node:assert/strict";
installDomStub(); globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { mergeHits } = await import("../src/next/screens/gallery-model.js");
const { fieldValueFor } = await import("../src/modules/field-labels.js");

const hit = (sub, sev, F) => ({ ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Severity: sev, Fields: { entityType: "EMAIL", matchedValue: "A@b.c", sourceSubArtifact: sub, confidence: "Plausible", occurrenceCount: "2", pathCount: "1", ...F } });

test("the same value in three sources is one row, strongest headline, all sources listed", () => {
  const rows = mergeHits([hit("Spotlight Store", "Low", {}), hit("Document Content", "High", { path: "/u/doc.txt", matchedValue: "a@b.c" }), hit("Browsing History", "Medium", {})]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].Severity, "High");
  assert.equal(rows[0].Fields.sourceSubArtifact, "Document Content");
  assert.equal(rows[0].Fields.foundIn, "Spotlight Store, Document Content, Browsing History");
  assert.equal(rows[0].Fields.occurrenceCount, "6");
  assert.equal(rows[0].Fields.pathCount, "3");
  assert.equal(JSON.parse(rows[0].Fields.sourceHits).length, 3);
  assert.match(fieldValueFor("sourceHits", rows[0].Fields.sourceHits), /1\. Document Content · High/);
});

test("different values and different lists stay separate; confidence breaks a severity tie", () => {
  const rows = mergeHits([hit("Spotlight Store", "Low", {}), hit("Spotlight Store", "Low", { matchedValue: "x@y.z" }), hit("Document Content", "Low", { confidence: "Confirmed", matchedValue: "a@b.c" })]);
  assert.equal(rows.length, 2);
  assert.equal(rows.find((r) => r.Fields.matchedValue.toLowerCase() === "a@b.c").Fields.confidence, "Confirmed");
  const kw = mergeHits([{ ...hit("A", "Low", {}), Fields: { listName: "L1", matchedValue: "v", sourceSubArtifact: "A" } }, { ...hit("A", "Low", {}), Fields: { listName: "L2", matchedValue: "v", sourceSubArtifact: "A" } }]);
  assert.equal(kw.length, 2);
});

test("the same file in two sources counts once; occurrences default to 1 per member", () => {
  const rows = mergeHits([hit("A", "Low", { path: "/u/a.txt", occurrenceCount: undefined }), hit("B", "Low", { path: "/u/a.txt", alsoFoundAt: "/u/b.txt" })]);
  assert.equal(rows[0].Fields.pathCount, "2");
  assert.equal(rows[0].Fields.occurrenceCount, "3");
});

test("equal tier and confidence prefer the member in a user file", () => {
  const rows = mergeHits([hit("A", "Low", { path: "/var/x" }), hit("B", "Low", { path: "/Users/me/d.txt" })]);
  assert.equal(rows[0].Fields.sourceSubArtifact, "B");
});
