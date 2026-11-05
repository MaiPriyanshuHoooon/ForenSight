import { test } from "node:test";
import assert from "node:assert/strict";
import { isPhoneReport } from "../src/modules/phone.js";

const msg = (thread, ts, dir, body, extra = {}) => ({
  ModuleId: "mobile.android", SubArtifact: "Messages",
  Fields: { thread_id: thread, timestamp_utc: ts, direction: dir, counterpart: "+919876544102", body, app: "SMS", ...extra },
});

test("only Android and iPhone evidence sources are phone reports", () => {
  assert.equal(isPhoneReport({ EvidenceSource: { Kind: "AndroidPhone" } }), true);
  assert.equal(isPhoneReport({ EvidenceSource: { Kind: "iPhone" } }), true);
  assert.equal(isPhoneReport({ EvidenceSource: { Kind: "Computer" } }), false);
  assert.equal(isPhoneReport({}), false);
});

test("indicator check: a clean run, a hit and a skipped run each get their own verdict", async () => {
  const { indicatorCheck } = await import("../src/modules/phone.js");
  const fp = (d) => ({ ModuleId: "analyzers.keywordhash", Detail: d });
  const files = [fp("Phone indicators: 'pegasus.stix2' - domain-name:value=1438, process:name=81; 0 malformed object(s) rejected; 0 unsupported pattern(s) not matched.")];
  const clean = indicatorCheck([...files, fp("Phone indicators: No known indicators found (10,978 indicators from 19 files checked against 571 facts). This is not a statement that the phone is uncompromised.")], []);
  assert.equal(clean.state, "clean");
  assert.deepEqual([clean.indicators, clean.fileCount, clean.factsChecked], [10978, 19, 571]);
  assert.deepEqual(clean.files, [{ name: "pegasus.stix2", total: 1519 }]);
  const hit = indicatorCheck([fp("Phone indicators: 2 known-indicator match(es) (100 indicators from 1 files checked against 50 facts).")],
    [{ ModuleId: "analyzers.keywordhash", SubArtifact: "Phone Indicator Match", Fields: { malwareName: "Pegasus", matchedValue: "bh" } }]);
  assert.equal(hit.state, "hit");
  assert.equal(indicatorCheck([fp("Phone indicators: No indicator files supplied — compromise check not run.")], []).state, "not-run");
  assert.equal(indicatorCheck([], []), null); // a computer report: no card at all
});
