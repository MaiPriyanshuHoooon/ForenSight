// Machine Summary conclusions panel: section builders (None found vs Not assessed, ordering, counts, synthetic posture/off-host).
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
globalThis.requestAnimationFrame = () => 0;
const { buildConclusions } = await import("../src/modules/machine-conclusions.js");
const { parseFinding } = await import("../src/modules/correlation.js");

const f = (ModuleId, SubArtifact, Fields = {}, Severity = null) => ({ ModuleId, SubArtifact, Fields, Severity, Classification: Severity ? "ThreatAnomaly" : "Observation" });
const mod = (Id, extra = {}) => ({ Id, DisplayName: Id, IsAnalyzer: false, NotRun: false, IncompleteReason: null, ...extra });
const finding = (id, rule, group, Severity, extra = {}) => f("analyzers.correlation", "Correlated Finding", { finding_id: id, rule_id: rule, title: `T ${id}`, triage_group: group, steps: "[]", ...extra }, Severity);
const by = (s, id) => s.find((x) => x.id === id);

test("six sections in the specified order", () => {
  assert.deepEqual(buildConclusions({ facts: [], modules: [] }).map((s) => s.id), ["encryption", "threats", "correlated", "posture", "offhost", "notexamined"]);
});

test("empty with no modules is Not assessed; a run module with no facts is None found", () => {
  const none = buildConclusions({ facts: [], modules: [] });
  for (const id of ["encryption", "threats", "correlated", "posture", "offhost"]) assert.equal(by(none, id).state, "unassessed", id);
  assert.equal(by(none, "notexamined").state, "none");
  const ran = buildConclusions({ facts: [], modules: [mod("crossplatform.encryption"), mod("crossplatform.liveioc")] });
  assert.equal(by(ran, "encryption").state, "none");
  assert.equal(by(ran, "threats").state, "none");
  const failed = buildConclusions({ facts: [], modules: [mod("crossplatform.encryption", { IncompleteReason: "Collection failed" })] });
  assert.equal(by(failed, "encryption").state, "unassessed");
});

test("CriticalFde, containers and volume state; CriticalIoc stays a separate Critical line with its own tag", () => {
  const facts = [
    f("analyzers.encryption", "Active Full-Disk Encryption", { volume: "/", os_provider: "FileVault" }, "CriticalFde"),
    f("analyzers.encryption", "Encrypted Container (corroborated by the container tool's own history)", { path: "/a" }, "High"),
    f("analyzers.encryption", "Potential Encrypted Container (heuristic — not confirmable)", { path: "/b" }, "Medium"),
    f("crossplatform.encryption", "FDE Volume State", { volume: "/", os_provider: "FileVault", fde_active: "true" }),
    f("crossplatform.encryption", "FDE Volume State", { volume: "D:", os_provider: "BitLocker", fde_active: "false" }),
    f("analyzers.liveioc", "C2 Endpoint Match", { remote_address: "203.0.113.5:443", owner_command: "evil" }, "CriticalIoc"),
    f("analyzers.keywordhash", "YARA Hit", { path: "/x" }, "High"),
    f("analyzers.keywordhash", "YARA Hit", { path: "/y" }, "High"),
  ];
  const s = buildConclusions({ facts, modules: [] });
  const enc = by(s, "encryption").lines;
  assert.equal(enc[0].tag, "Full-Disk Encryption");
  assert.equal(enc[0].tier, "critical");
  assert.match(enc[1].text, /2 encrypted containers.*1 confirmed/);
  assert.equal(enc.filter((l) => l.tag === "Disk Encryption State").length, 1, "FileVault state is covered by the Critical line");
  assert.match(enc.at(-1).text, /BitLocker is off for D:/);
  const thr = by(s, "threats").lines;
  assert.equal(thr[0].tag, "Live Indicator");
  assert.equal(thr[0].tier, "critical");
  assert.match(thr[1].text, /^2 YARA rule matches/);
});

test("correlated: counts per group, top findings by severity, posture counted but not in the top list", () => {
  const facts = [
    finding("COR-1", "A", "Execution", "Medium"), finding("COR-2", "B", "Execution", "High"),
    finding("COR-3", "C", "Internet", "CriticalIoc"), finding("COR-4", POSTURE_RULE, "Hiding", "High"),
    finding("COR-5", "COR-UNLINKED-01", "Unlinked", "Low"),
    f("analyzers.correlation", "Correlation Coverage", { rules: "[]" }),
  ];
  const lines = by(buildConclusions({ facts, modules: [] }), "correlated").lines;
  const groups = lines.filter((l) => l.tag === "Group");
  assert.deepEqual(groups.map((l) => l.text), ["1 finding in Internet.", "2 findings in Programs run.", "1 finding in Deleted or cleared items."]);
  assert.equal(groups.length, 3);
  const top = lines.filter((l) => l.tag === "Top Finding");
  assert.deepEqual(top.map((l) => l.finding), ["COR-3", "COR-2", "COR-1"]);
});
const POSTURE_RULE = "COR-POSTURE-01";

test("posture: severity, score, signals, not_examined as module names; absent finding is None found only when the rule was evaluated", () => {
  const steps = JSON.stringify([{ step: "Tor installed", item: "tor.exe" }, { step: "Wiper ran" }]);
  const facts = [finding("COR-9", POSTURE_RULE, "Hiding", "High", { posture_score: "11", steps, not_examined: "crossplatform.a, crossplatform.b" }), f("analyzers.correlation", "Correlation Coverage", { rules: "[]" })];
  const s = buildConclusions({ facts, modules: [mod("crossplatform.a", { DisplayName: "Module A" })] });
  const p = by(s, "posture");
  assert.equal(p.lines[0].tier, "high");
  assert.match(p.lines[0].text, /score of 11/);
  assert.equal(p.lines.length, 3);
  assert.equal(p.lines[1].text, "Tor installed: tor.exe");
  assert.match(p.note, /Module A, crossplatform\.b/);
  assert.match(by(s, "notexamined").lines.at(-1).text, /Module A/);
  const cov = (status) => f("analyzers.correlation", "Correlation Coverage", { rules: JSON.stringify([{ rule_id: POSTURE_RULE, name: "p", status, found: 0 }]) });
  assert.equal(by(buildConclusions({ facts: [cov("evaluated, no match")], modules: [] }), "posture").state, "none");
  assert.equal(by(buildConclusions({ facts: [cov("not evaluable: did not run")], modules: [] }), "posture").state, "unassessed");
});

test("off-host evidence: one line per item, labelled seize or request, unscored", () => {
  const facts = [f("analyzers.correlation", "Off-host Evidence", { item_kind: "vm", item: "kali.vmdk", location: "E:\\VMs", reason: "disk image is not on this host", source_module: "m", source_sub_artifact: "s", source_path: "p" }), f("analyzers.correlation", "Off-host Evidence", { item_kind: "cloud", item: "Dropbox" })];
  const o = by(buildConclusions({ facts, modules: [] }), "offhost");
  assert.equal(o.lines.length, 2);
  assert.match(o.lines[0].text, /virtual machine named kali\.vmdk at E:\\VMs is not on this disk: disk image/);
  assert.equal(o.lines[0].tier, null);
  assert.match(o.note, /Seize or request before leaving/);
});

test("not examined: failed, not-run and trimmed tables", () => {
  const modules = [mod("a", { DisplayName: "Alpha", IncompleteReason: "Collection failed — X: boom." }), mod("b", { DisplayName: "Beta", NotRun: true, IncompleteReason: "Not run: not entitled by the current licence." }), mod("c", { IsAnalyzer: true, IncompleteReason: "ignored" })];
  const lines = by(buildConclusions({ facts: [], modules, truncations: [{ ModuleId: "m", SubArtifact: "Big", Carried: 10, Total: 50 }, { ModuleId: "m", SubArtifact: "Full", Carried: 5, Total: 5 }] }), "notexamined").lines;
  assert.deepEqual(lines.map((l) => l.tag), ["Completed With Errors", "Not Run", "Partly Shown"]);
  assert.match(lines[1].text, /Beta: Not run\. Not entitled/);
  assert.match(lines[2].text, /1 table partly shown.*40 rows.*Big 10 of 50/);
});

test("parseFinding carries rule_source", () => {
  assert.equal(parseFinding(finding("COR-7", "X", "Hiding", "High", { rule_source: "hq-pack:rules.json@ab12cd34" })).ruleSource, "hq-pack:rules.json@ab12cd34");
  assert.equal(parseFinding(finding("COR-8", "X", "Hiding", "High")).ruleSource, "");
});

test("top findings: capped at five, ties broken by id, Unlinked and posture excluded", () => {
  const facts = [..."FEDCBAG"].map((c) => finding(`COR-${c}`, `R${c}`, "Execution", "High"));
  facts.push(finding("COR-Z", "COR-UNLINKED-01", "Unlinked", "CriticalIoc"), finding("COR-Y", POSTURE_RULE, "Hiding", "CriticalIoc"));
  const top = by(buildConclusions({ facts, modules: [] }), "correlated").lines.filter((l) => l.tag === "Top Finding");
  assert.deepEqual(top.map((l) => l.finding), ["COR-A", "COR-B", "COR-C", "COR-D", "COR-E"]);
});

test("off-host: unknown kind, missing fields and hostile text stay plain strings", () => {
  const facts = [
    f("analyzers.correlation", "Off-host Evidence", { item_kind: "mystery", item: "<img src=x onerror=1>", reason: "gone...  " }),
    f("analyzers.correlation", "Off-host Evidence", {}),
  ];
  const lines = by(buildConclusions({ facts, modules: [] }), "offhost").lines;
  assert.equal(lines[0].text, "A mystery named <img src=x onerror=1> is not on this disk: gone.");
  assert.equal(lines[0].term, "<img src=x onerror=1>");
  assert.equal(lines[1].text, "A item named unnamed is not on this disk.");
  assert.equal(lines[1].term, "Off-host Evidence");
});

test("posture: a finding with no not_examined and no steps has one line and no note", () => {
  const p = by(buildConclusions({ facts: [finding("COR-9", POSTURE_RULE, "Hiding", "Medium", { posture_score: "3" })], modules: [] }), "posture");
  assert.equal(p.lines.length, 1);
  assert.equal(p.note, null);
  assert.equal(p.lines[0].tier, "medium");
});

test("critical FDE with no volume or provider still yields a line naming this machine", () => {
  const e = by(buildConclusions({ facts: [f("analyzers.encryption", "Active Full-Disk Encryption", {}, "CriticalFde")], modules: [] }), "encryption").lines;
  assert.match(e[0].text, /Full-disk encryption is active on this machine\./);
});
