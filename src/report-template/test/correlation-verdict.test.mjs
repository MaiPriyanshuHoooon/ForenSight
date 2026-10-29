// Empty-state verdict on the Correlation page and the phone-only Machine Summary.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub, findAll } from "./dom-stub.mjs";

installDomStub();
for (const k of ["createElement", "createElementNS"]) {
  const make = document[k];
  document[k] = (...a) => { const n = make(...a); return Object.assign(n, { style: { setProperty() {} }, append: (...c) => c.forEach((x) => n.appendChild(x)), scrollIntoView() {}, clientWidth: 900, clientHeight: 400, offsetWidth: 900, offsetHeight: 400, scrollTo() {}, querySelectorAll: () => [] }); };
}
globalThis.requestAnimationFrame = () => 0;
globalThis.cancelAnimationFrame = () => {};
globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };

const { buildVerdict, renderVerdict, isPhoneOnly } = await import("../src/modules/correlation-verdict.js");
const { renderCorrelation } = await import("../src/modules/correlation.js");
const { renderMachineSummary } = await import("../src/modules/correlation-machine.js");

const text = (n) => (n.textContent ?? "") + (n.children ?? []).map(text).join("");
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

test("clean phone scan: headline, sub-line, checked lines, limits, links", () => {
  const facts = [cov(RULES, { checked_span: "2024-01-01 → 2024-03-01", checked_sources: "Messages 1327; Call Log 2009" }), day("2024-01-01"), phone("Messages"), phone("Call Log")];
  const v = buildVerdict(facts[0], facts, [facts[1]]);
  assert.equal(v.state, "clean");
  const host = document.createElement("div");
  renderVerdict(host, v, () => {});
  const t = text(host);
  assert.match(t, /No linked findings: 2 rules checked, none matched\./);
  assert.match(t, /Checked against 3,500 dated acts across Messages 1327; Call Log 2009 \(2024-01-01 → 2024-03-01\)/);
  assert.match(t, /Code then payment: 163 code messages received; 0 sent on/);
  assert.match(t, /Bare rule: found 0/);
  assert.match(t, /Needs Prefetch: no Prefetch source/);
  assert.match(t, /2 computer rules: not applicable to a phone/);
  assert.match(t, /App use: an iPhone backup holds no app-usage history/);
  assert.match(t, /WhatsApp, Telegram/);
  assert.match(t, /Unlinked signals appear here/);
  assert.deepEqual(v.pages.map((p) => p.href), ["#sub-mobile-ios-messages", "#sub-mobile-ios-call-log"]);
  assert.equal(findAll(host, "a").length, 2);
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
  const host = document.createElement("div");
  renderVerdict(host, v, null);
  const t = text(host);
  assert.match(t, /Not assessed/);
  assert.doesNotMatch(t, /No linked findings: /);
  assert.equal(buildVerdict(null, [], []).state, "not-assessed");
});

test("phone-only detection ignores analyzers but not computer modules", () => {
  assert.ok(isPhoneOnly([phone("Messages"), cov([])]));
  assert.ok(!isPhoneOnly([phone("Messages"), { ModuleId: "windows.artifacts", SubArtifact: "Prefetch", Fields: {} }]));
  assert.ok(!isPhoneOnly([cov([])]));
});

const ctx = (facts) => ({ facts, modules: [], truncations: [], scanMetadata: {} });

test("phone-only Machine Summary hides Programs and Endpoints with one line", () => {
  const c = document.createElement("div");
  renderMachineSummary(c, ctx([phone("Messages"), cov(RULES)]));
  assert.match(text(c), /Programs and network endpoints are computer artifacts; not shown for a phone\./);
  assert.doesNotMatch(text(c), /Programs from/);
});

test("desktop Machine Summary keeps its Programs filter", () => {
  const c = document.createElement("div");
  renderMachineSummary(c, ctx([{ ModuleId: "windows.artifacts", SubArtifact: "Prefetch", Fields: { executable_path: "C:\\x\\a.exe", execution_sources: "Prefetch" } }]));
  assert.match(text(c), /Programs from/);
  assert.doesNotMatch(text(c), /not shown for a phone/);
});

test("Correlation page: no findings shows the verdict; with a finding the verdict is absent", () => {
  const c = document.createElement("div");
  renderCorrelation(c, ctx([phone("Messages"), cov(RULES), day("2024-01-01")]));
  assert.match(text(c), /No linked findings: 2 rules checked/);
  assert.match(text(c), /Storyline, Flow and Graph appear when there are linked findings/);
  const d = document.createElement("div");
  const finding = { ModuleId: COR, SubArtifact: "Correlated Finding", Severity: "High", Fields: { finding_id: "COR-1", rule_id: "COR-X", title: "Copied to USB", steps: "[]", evidence: "e" } };
  renderCorrelation(d, ctx([{ ModuleId: "windows.artifacts", SubArtifact: "Prefetch", Fields: {} }, cov(RULES), finding]));
  assert.doesNotMatch(text(d), /No linked findings: /);
  assert.doesNotMatch(text(d), /appear when there are linked findings/);
  assert.match(text(d), /Copied to USB/);
});
