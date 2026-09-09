// Pins the order a content-extraction table opens in. A real Lab sweep returns thousands of rows in
// walk order, which is not information; the rows an examiner wants first are the pictures and the
// ordinary office documents.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();

const { formatRank } = await import("../src/modules/facts-table.js");

const fact = (format) => ({ Fields: format === undefined ? {} : { format } });

test("images, then pdf, docx, txt and pptx, ahead of every other format", () => {
  const order = ["image", "pdf", "docx", "text", "pptx"];
  const ranks = order.map((f) => formatRank(fact(f)));

  assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  assert.equal(new Set(ranks).size, order.length);
  for (const other of ["rtf", "eml", "xlsx", "doc", "msg", "xls", "ppt"])
    assert.ok(formatRank(fact(other)) > Math.max(...ranks), `${other} must sort after the priority formats`);
});

test("a fact with no format at all ties with every other, so non-content tables keep their order", () => {
  assert.equal(formatRank(fact(undefined)), formatRank(fact("anything-else")));
  assert.equal(formatRank(undefined), formatRank(fact(null)));
});

test("the format label is matched case-insensitively", () => {
  assert.equal(formatRank(fact("IMAGE")), formatRank(fact("image")));
});
