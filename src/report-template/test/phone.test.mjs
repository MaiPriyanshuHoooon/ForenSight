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
