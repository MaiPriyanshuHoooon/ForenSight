// Correlated Findings display words: titles, chains, link values and rule sections come from stable keys, never from the engine's prose title.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
for (const k of ["createElement", "createElementNS"]) {
  const make = document[k];
  document[k] = (...a) => Object.assign(make(...a), { style: { setProperty() {} } });
}

const { parseFinding } = await import("../src/modules/correlation.js");
const { describe, titleCase, chainParts, mergedTitle, ruleSections, notCheckedReason, sortMerge, GROUP_TITLE } = await import("../src/modules/correlation-display.js");
const { verbOf } = await import("../src/modules/correlation-flow.js");
const { NOT_EVALUABLE } = await import("../src/modules/correlation-summary.js");

const mk = (rule, steps, extra = {}) => parseFinding({ SubArtifact: "Correlated Finding", Severity: "High", Fields: { rule_id: rule, finding_id: `${rule}#1`, title: "engine prose: ignored", steps: JSON.stringify(steps), ...extra } });
const names = { "COR-ACCTABUSE-01": "Account abuse", "COR-FLAGIN-01": "Flagged file arrived from outside" };
const rn = (id) => names[id];

test("Title Case keeps small words lower and capitalises hyphenated parts", () => {
  assert.equal(titleCase("Repeated failed sign-ins, then success"), "Repeated Failed Sign-Ins, then Success");
  assert.equal(titleCase("Account abuse"), "Account Abuse");
});

test("a chain finding is named from its stages and the program", () => {
  const f = mk("COR-CHAIN-01", [
    { step: "Set to start automatically", item: "SeedSvc", process: "C:\\Users\\Public\\svchost-update.exe" },
    { step: "Ran", item: "SVCHOST-UPDATE.EXE", process: "SVCHOST-UPDATE.EXE" },
    { step: "Ran", item: "C:\\Users\\Public\\svchost-update.exe", process: "C:\\Users\\Public\\svchost-update.exe" },
    { step: "Flagged", item: "C:\\Users\\Public\\svchost-update.exe" },
  ]);
  assert.equal(describe(f, rn).title, "Program Set to Start and Run \u2014 svchost-update.exe");
});

test("a match finding names the match kind from the step's artifact type and the cited artifact's fields", () => {
  const f = mk("COR-FLAGIN-01", [{ step: "Flagged file", sub_artifact: "Keyword Hit", item: "/Users/p/Downloads/Feature List.docx" }, { step: "Arrived", sub_artifact: "Downloads", item: "/Users/p/Downloads/Feature List.docx", link_type: "record", join_key: "Path" }]);
  const d = describe(f, rn, () => ({ Fields: { matchedValue: "Encrypted Container", listName: "financial-crime-terms" } }));
  assert.equal(d.title, "Keyword Match in Downloaded File \u2014 Feature List.docx");
  assert.match(d.sub, /^Matched keyword 'Encrypted Container' on list financial-crime-terms/);
  const h = describe(mk("COR-FLAGIN-01", [{ step: "Flagged file", sub_artifact: "Hash Match", item: "C:\\a\\tool.exe" }]), rn);
  assert.equal(h.title, "Hash Match in Downloaded File \u2014 tool.exe");
});

test("a posture finding lists every object and never reads as flagged", () => {
  const f = mk("COR-POSTURE-01", [
    { step: "Tor with bridges configured", sub_artifact: "Dark-Web Apps", item: "bridge transports: obfs4, Tor last wrote its state at 2026-08-20T09:02:11.0000000Z" },
    { step: "Wiper configured", sub_artifact: "Encryption & Anti-Forensics", item: "BleachBit, config last written 2026-08-27T04:24:44.9560259Z" },
    { step: "VPN", sub_artifact: "VPN Apps", item: "OpenVPN" }, { step: "W", sub_artifact: "Crypto Wallet Files", item: "Electrum" }, { step: "T", sub_artifact: "P2P Apps", item: "x" },
  ]);
  const d = describe(f, rn);
  assert.equal(d.title, "Anonymity and Anti-Forensic Tools \u2014 Tor (bridges), BleachBit, VPN profiles, Crypto wallet, +1");
  assert.doesNotMatch(d.sub, /T\d\d:\d\d/);
});

test("other rules read Title Case rule name, dash, object", () => {
  assert.equal(describe(mk("COR-ACCTABUSE-01", [{ step: "Account created", item: "p2-admin" }]), rn).title, "Account Abuse \u2014 p2-admin");
});

test("the chain line collapses consecutive repeats", () => {
  const f = mk("COR-CHAIN-01", ["File seen (file-system record)", "File seen (file-system record)", "Arrived", "Ran", "Ran", "Set to start automatically"].map((step, i) => ({ step, act_utc: `2026-01-01T00:00:0${i}Z` })));
  assert.deepEqual(chainParts(f), ["File seen \u00d72", "Arrived", "Ran \u00d72", "Set to start"]);
});

test("a merged step reads as a count of what it stands for", () => {
  assert.equal(mergedTitle({ step: "Failed sign-ins before", record_count: 6 }), "6 failed sign-ins");
  assert.equal(mergedTitle({ step: "Cryptocurrency wallet present", record_count: 3 }), null);
  assert.equal(mergedTitle({ step: "Failed sign-ins", record_count: 1 }), null);
});

test("link words name the shared value", () => {
  assert.equal(verbOf({ link_type: "record", join_key: "Path", join_value: "/users/p/downloads/p5tool", item: "/Users/p/Downloads/p5tool" }), "same file: p5tool");
  assert.equal(verbOf({ link_type: "value", join_key: "Name", join_value: "name:p2-admin", account: "p2-admin" }), "same account name: p2-admin");
  assert.equal(verbOf({ link_type: "identity", join_key: "Sid", join_value: "S-1-5-21-1", account: "Priyanshu" }), "same account: Priyanshu");
  assert.equal(verbOf({ link_type: null }), null);
});

test("rules split into Matched, No Match and Not Checked; limitation prose does not make a rule unchecked", () => {
  const rules = [
    { rule_id: "A", name: "Account abuse", status: "evaluated, 1 found", found: 1 },
    { rule_id: "B", name: "Program run from removable volume", status: "evaluated, no match; not evaluable without the Prefetch path", found: 0 },
    { rule_id: "C", name: "One-time code passed on", status: "not evaluable: mobile.android did not run; SMS only", found: 0 },
    { rule_id: "TRIAGE-VERDICT-01", name: "Triage verdict", status: "evaluated, SEIZE 77", found: 1 },
  ];
  const s = ruleSections(rules, new Map([["A", [{ id: "A#1" }]]]), NOT_EVALUABLE, (id) => id);
  assert.deepEqual([s.matched.length, s.none.length, s.not.length], [1, 1, 1]);
  assert.equal(s.not[0].reason, "Android Phone did not run");
  assert.equal(notCheckedReason("source present, 0 rows (Downloads: none occurred, or auditing off)", (id) => id), "Downloads: none occurred, or auditing off");
});

test("identical findings merge and the single-signals listing is never a finding", () => {
  const a = mk("COR-CLOUDHIT-01", [{ step: "Flagged file", item: "/x.eml" }], { finding_id: "A", accounts: "Me; me" });
  const b = mk("COR-CLOUDHIT-01", [{ step: "Flagged file", item: "/x.eml" }], { finding_id: "B", accounts: "me" });
  const u = mk("COR-UNLINKED-01", [], { finding_id: "U" });
  const m = sortMerge([a, b, u]);
  assert.equal(m.list.length, 1);
  assert.equal(m.alias.get("B"), "A");
});

test("group titles use the Dashboard area words", () => {
  assert.equal(GROUP_TITLE.Matches, "Hash and Keyword Matches");
  assert.equal(GROUP_TITLE.Hiding, "Anti-Forensics and Concealment");
});
