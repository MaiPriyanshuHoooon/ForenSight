import { test } from "node:test";
import assert from "node:assert/strict";
import { isPhoneReport, groupThreads, messageHitIndex, messageSpanIndex } from "../src/modules/phone.js";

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

test("messages group by thread, newest thread first, oldest message first, named from contacts", () => {
  const threads = groupThreads([
    msg("1", "2026-10-25T10:00:00Z", "outgoing", "second"),
    msg("1", "2026-10-25T09:00:00Z", "incoming", "first", { counterpart_name: "Amit" }),
    msg("2", "2026-10-26T09:00:00Z", "incoming", "newest"),
  ]);
  assert.deepEqual(threads.map((t) => t.messages.length), [1, 2]);
  assert.equal(threads[1].title, "Amit");
  assert.deepEqual(threads[1].messages.map((m) => m.Fields.body), ["first", "second"]);
  assert.equal(threads[1].preview, "second");
});

test("a WhatsApp chat sharing its number with an iMessage chat stays its own conversation and a group is titled by its name", () => {
  const wa = (thread, ts, body, extra = {}) => msg(thread, ts, "incoming", body, { app: "WhatsApp", ...extra });
  const threads = groupThreads([
    msg("5", "2026-10-25T09:00:00Z", "incoming", "sms"),
    wa("wa:5", "2026-10-25T10:00:00Z", "g1", { chat_type: "group", chat_name: "Test Group", counterpart_name: "Speaker One", counterpart: "+10000000001" }),
    wa("wa:5", "2026-10-25T11:00:00Z", "g2", { chat_type: "group", chat_name: "Test Group", counterpart_name: "Speaker Two", counterpart: "+10000000002" }),
  ]);
  assert.equal(threads.length, 2);
  const group = threads.find((t) => t.app === "WhatsApp");
  assert.deepEqual([group.title, group.number], ["Test Group", "group chat"]);
});

test("hit index keeps only analyzer hits on phone messages, at their highest severity", () => {
  const hit = (sev, value, sub = "Messages", mod = "mobile.android") => ({
    Severity: sev, Fields: { matchKind: "pii:upi", matchedValue: value, sourceModuleId: mod, sourceSubArtifact: sub, entityType: "IN_UPI_ID" },
  });
  const index = messageHitIndex([hit("Low", "raj@okhdfc"), hit("Medium", "raj@okhdfc"), hit("High", "x@y", "Call Log"), hit("High", "z@y", "Messages", "windows.artifacts")]);
  assert.deepEqual([...index.keys()], ["raj@okhdfc"]);
  assert.equal(index.get("raj@okhdfc").severity, "Medium");
});

test("span index keys a masked seed phrase by message and original span", () => {
  const f = { Severity: "High", Fields: { matchKind: "pii:SeedPhrase", sourceModuleId: "mobile.ios", sourceSubArtifact: "Messages", fieldName: "body", record_id: "7", offset: "11", matchLength: "71", entityType: "CRYPTO_SEED_PHRASE" } };
  const idx = messageSpanIndex([f, { ...f, Fields: { ...f.Fields, matchLength: undefined } }]);
  assert.deepEqual(idx.get("mobile.ios:7"), [{ start: 11, len: 71, severity: "High", kind: "CRYPTO_SEED_PHRASE" }]);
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
