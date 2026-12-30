// Rows past the start-up limit: loaded, counted, searched and exported from their zipped parts.
import test from "node:test";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";

const zip = (v) => gzipSync(Buffer.from(JSON.stringify(v))).toString("base64");
const f = (ModuleId, SubArtifact, Fields) => ({ ModuleId, SubArtifact, Classification: "SystemContextMetric", Severity: null, Fields });
const wa = [f("mobile.ios", "WhatsApp Messages", { timestamp_utc: "2026-01-01T00:00:00Z", counterpart: "+911234567890", chat_name: "Asha", direction: "incoming", body: "needle in a chat" })];
const log = Array.from({ length: 9000 }, (_, i) => f("macos.artifacts.lab", "macOS FSEvents", { path: i === 8999 ? "/tmp/needle.txt" : `/tmp/${i}` }));
const doc = [f("analyzers.keywordhash", "PII Hit", { matchKind: "pii", sourceModuleId: "crossplatform.contentextraction", matchedValue: "=needle", path: "/d" })];
const nodes = {
  "forensight-data": zip({ ScanMetadata: { ModulesRun: [], SubArtifactStats: [] }, ModuleIslands: [], OverflowParts: [
    { ModuleId: "mobile.ios", SubArtifact: "WhatsApp Messages", ElementId: "a", Count: 1 }, { ModuleId: "macos.artifacts.lab", SubArtifact: "macOS FSEvents", ElementId: "b", Count: 9000 },
    { ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", ElementId: "c", Count: 1, View: "document" }] }),
  a: zip(wa), b: zip(log), c: zip(doc),
};
globalThis.document = { getElementById: (id) => (id in nodes ? { get textContent() { return nodes[id]; }, set textContent(v) { nodes[id] = v; } } : null) };
const D = await import("../src/modules/data.js");
await D.readInjectedData();

test("every zipped part is loaded, counted, searched and exported, and can be opened again", async () => {
  const rows = await D.readCountedRows();
  assert.deepEqual(rows.map((r) => r.SubArtifact).sort(), ["PII Hit", "WhatsApp Messages"], "the file-system log is not counted from its rows");
  assert.equal(rows.find((r) => r.SubArtifact === "WhatsApp Messages").Fields.chat_name, "Asha");

  for (let again = 0; again < 2; again++) {
    let seen = 0; const [p] = D.overflowOf("macos.artifacts.lab", "macOS FSEvents"), r = await p.load((l) => { seen += l.length; });
    assert.equal(r.rows.length, 9000); assert.equal(seen, 9000);
  }
  assert.equal(D.overflowOf("crossplatform.contentextraction", "Document Extraction").length, 1);
  assert.equal(D.overflowOf("analyzers.keywordhash", "PII Hit").length, 1);

  let n = 0, last = 0; await D.searchOverflow([{ substring: ["needle"], boundary: [] }], 10, (r, done) => { n += r.n; last = done; });
  assert.equal(n, 3, "message text, file path and keyword match"); assert.equal(last, 9002);

  const ctl = new AbortController(); ctl.abort(new Error("typed again"));
  await assert.rejects(D.searchOverflow([{ substring: ["needle"], boundary: [] }], 10, () => assert.fail("a cancelled search reports nothing"), ctl.signal), /typed again/);

  const csv = await Promise.all((await D.exportOverflow("csv", () => {})).map((r) => r.blob.text()));
  assert.equal(csv.join("").trimEnd().split("\r\n").length, 5 + 9000 + 4); assert.ok(csv[2].includes("'=needle"), "a formula is defused");
  const json = JSON.parse(`[0${(await Promise.all((await D.exportOverflow("json", () => {})).map((r) => r.blob.text()))).join("")}]`);
  assert.equal(json.length, 9003);
});
