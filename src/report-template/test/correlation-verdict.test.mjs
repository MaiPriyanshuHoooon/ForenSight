// Verdict model for the Correlation page's empty state (buildVerdict); the renderers were removed with the legacy UI.
import test from "node:test";
import assert from "node:assert/strict";
import { buildVerdict, isPhoneOnly } from "../src/modules/correlation-verdict.js";

const COR = "analyzers.correlation";
const cov = (rules, extra = {}) => ({ ModuleId: COR, SubArtifact: "Correlation Coverage", Fields: { rules: JSON.stringify(rules), dated_acts_counted: "3500", ...extra } });
const day = (d) => ({ ModuleId: COR, SubArtifact: "Activity Day", Fields: { account: "Unattributed", day_utc: d, quarter_hour_counts: "1,0" } });
const phone = (sub, mod = "mobile.ios") => ({ ModuleId: mod, SubArtifact: sub, Fields: {} });
const RULES = [
  { rule_id: "COR-PH1-01", name: "Code then payment", status: "ran", found: 0, checked: "163 code messages received; 0 sent on" },
  { rule_id: "COR-PH2-01", name: "Bare rule", status: "ran", found: 0 },
  { rule_id: "R3", name: "Needs Prefetch", status: "not evaluable: no Prefetch source", found: 0 },
  { rule_id: "R4", name: "USB copy", status: "not applicable to a phone", found: 0 },
  { rule_id: "R5", name: "Run key", status: "not applicable to a phone", found: 0 },
];

test("clean phone scan: state, span and linked pages", () => {
  const facts = [cov(RULES, { checked_span: "2024-01-01 → 2024-03-01", checked_sources: "Messages 1327; Call Log 2009" }), day("2024-01-01"), phone("Messages"), phone("Call Log")];
  const v = buildVerdict(facts[0], facts, [facts[1]]);
  assert.equal(v.state, "clean");
  assert.deepEqual(v.pages.map((p) => p.href), ["#sub-mobile-ios-messages", "#sub-mobile-ios-call-log"]);
});

test("phone-only scan: computer rules that ran do not make it clean; all phone rules not evaluable is Not assessed", () => {
  const facts = (rules) => [cov(rules), phone("Messages")];
  const ran = [{ rule_id: "COR-USB-01", name: "USB copy", status: "evaluated, no match", found: 0 }, { rule_id: "COR-PH1-01", name: "Code", status: "not evaluable: mobile.ios did not run", found: 0 }];
  const f1 = facts(ran);
  const v1 = buildVerdict(f1[0], f1, []);
  assert.equal(v1.state, "not-assessed");
  assert.deepEqual(v1.na.map((r) => r.rule_id), ["COR-USB-01"]);
  const f2 = facts([...ran, { rule_id: "COR-PH2-01", name: "Sideload", status: "evaluated, no match", found: 0 }]);
  const v2 = buildVerdict(f2[0], f2, []);
  assert.equal(v2.state, "clean");
  assert.deepEqual(v2.evaluated.map((r) => r.rule_id), ["COR-PH2-01"]);
  const withPc = [cov(ran), phone("Messages"), { ModuleId: "windows.artifacts", SubArtifact: "Prefetch", Fields: {} }];
  assert.equal(buildVerdict(withPc[0], withPc, []).evaluated.length, 1);   // a mixed scan counts the computer rule
});

test("span falls back to Activity Day facts; app-use limit drops once App Usage exists", () => {
  const facts = [cov(RULES), day("2024-02-02"), day("2024-01-05"), phone("App Usage")];
  const v = buildVerdict(facts[0], facts, [facts[1], facts[2]]);
  assert.equal(v.span, "2024-01-05 → 2024-02-02");
  assert.ok(!v.limits.some((l) => /App use/.test(l)));
});

test("every rule not evaluable is Not assessed, never the clean state", () => {
  const rules = [{ rule_id: "A", name: "A", status: "not evaluable: nothing", found: 0 }, { rule_id: "B", name: "B", status: "not applicable to a phone", found: 0 }];
  const facts = [cov(rules), phone("Messages")];
  const v = buildVerdict(facts[0], facts, []);
  assert.equal(v.state, "not-assessed");
  assert.equal(buildVerdict(null, [], []).state, "not-assessed");
});

test("phone-only detection ignores analyzers but not computer modules", () => {
  assert.ok(isPhoneOnly([phone("Messages"), cov([])]));
  assert.ok(!isPhoneOnly([phone("Messages"), { ModuleId: "windows.artifacts", SubArtifact: "Prefetch", Fields: {} }]));
  assert.ok(!isPhoneOnly([cov([])]));
});
