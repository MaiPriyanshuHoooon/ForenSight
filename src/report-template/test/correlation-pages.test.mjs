// P4 Correlation and Machine Summary pages: the pure logic behind findings, Checks, Programs, Endpoints, paging and pinch.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
// the shared stub lacks style and append(), which the endpoints card uses
for (const k of ["createElement", "createElementNS"]) {
  const make = document[k];
  document[k] = (...a) => { const n = make(...a); return Object.assign(n, { style: { setProperty() {} }, append: (...c) => c.forEach((x) => n.appendChild(x)) }); };
}
globalThis.requestAnimationFrame = () => 0;

const { parseFinding, checksLine } = await import("../src/modules/correlation.js");
const { buildPrograms, NOT_EVALUABLE } = await import("../src/modules/correlation-summary.js");
const { buildEndpoints, mapNodes, isListen, progOf, hostOf, placeOf } = await import("../src/modules/correlation-endpoints.js");
const { maxOf, onAccount, hourOf, DAY } = await import("../src/modules/correlation-ui.js");
const { quietHours } = await import("../src/modules/correlation-activity.js");

const fact = (SubArtifact, Fields, extra = {}) => ({ ModuleId: "test.module", SubArtifact, Fields, Severity: null, ...extra });

// ---- finding parsing ------------------------------------------------------------------------------

test("parseFinding reads every field, splits lists and dates the steps", () => {
  const f = parseFinding(fact("Correlated Finding", {
    finding_id: "COR-0001", rule_id: "COR-USB-01", title: "Copied to USB: report.docx", triage_group: "Removable",
    first_act_utc: "2026-10-01T09:00:00Z", last_act_utc: "2026-10-01T09:05:00Z", accounts: "alice; bob;",
    completeness: "3 of 3 steps", evidence: "line one\n\nline two", other_explanations: "backup job", label: "Lead",
    steps: JSON.stringify([{ step: "opened", act_utc: "2026-10-01T09:00:00Z" }, { step: "live", act_utc: null }, { step: "bad", act_utc: "not a time" }]),
  }, { Severity: "High" }));
  assert.equal(f.id, "COR-0001");
  assert.equal(f.rule, "COR-USB-01");
  assert.equal(f.shortName, "Copied to USB");
  assert.equal(f.group, "Removable");
  assert.equal(f.tier, "high");
  assert.deepEqual(f.accounts, ["alice", "bob"]);
  assert.deepEqual(f.evidence, ["line one", "line two"]);
  assert.deepEqual(f.others, ["backup job"]);
  assert.deepEqual(f.steps.map((s) => s.ms), [Date.parse("2026-10-01T09:00:00Z"), null, null]);
});

test("parseFinding survives a broken steps blob and missing fields", () => {
  const f = parseFinding(fact("Correlated Finding", { steps: "{not json" }));
  assert.deepEqual(f.steps, []);
  assert.equal(f.title, "Untitled correlated finding");
  assert.equal(f.tier, "low");
  assert.deepEqual(f.accounts, []);
  assert.deepEqual(parseFinding({ SubArtifact: "Correlated Finding" }).evidence, []);
});

// ---- quiet hours: the shared-fixture cases live in correlation-activity.test.mjs ------------------

test("quiet hours: 199 events is not assessed, 200 is", () => {
  const h = new Array(24).fill(0);
  h[10] = 199;
  assert.equal(quietHours(h), null);
  h[10] = 200;
  assert.equal(quietHours(h).filter(Boolean).length, 23);
  // exactly 5% of the busiest hour is not quiet: the rule is strictly under
  h[3] = 10;
  assert.equal(quietHours(h)[3], false);
});

// ---- Checks line --------------------------------------------------------------------------------

test("Checks line puts each rule in exactly one bucket, summing to the rule count", () => {
  const rules = [
    { rule_id: "A", found: 2, status: "ran" },
    { rule_id: "B", found: 1, status: "not evaluable: no source" }, // found wins over the status text
    { rule_id: "C", found: 0, status: "not evaluable: no Prefetch" },
    { rule_id: "D", found: 0, status: "did not run" },
    { rule_id: "E", found: 0, status: "source had 0 rows" },
    { rule_id: "F", found: 0, status: "scanned 10 rows, no match" },
    { rule_id: "G", status: "ran" },
  ];
  const line = checksLine(fact("Correlation Coverage", { rules: JSON.stringify(rules), unlinked_signals: "1" }));
  assert.equal(line, "Checks: 7 rules · 2 found · 2 no match · 3 not evaluable · 1 unlinked artifact");
  const [, n, found, none, notEval] = line.match(/(\d+) rules · (\d+) found · (\d+) no match · (\d+) not evaluable/).map(Number);
  assert.equal(found + none + notEval, n);
});

test("Checks line degrades on a missing record or a broken rules blob", () => {
  assert.match(checksLine(null), /no Correlation Coverage record/);
  assert.equal(checksLine(fact("Correlation Coverage", { rules: "[oops" })), "Checks: 0 rules · 0 found · 0 no match · 0 not evaluable · 0 unlinked artifacts");
});

// ---- Programs and the signing join --------------------------------------------------------------

test("Programs aggregate by leaf name and join signing on path or hash, worst verdict winning", () => {
  const facts = [
    fact("Prefetch", { executable_path: "C:\\Users\\x\\Downloads\\EVIL.EXE", execution_sources: "Prefetch, Amcache", times_seen_in_scan: "3", run_count: "4", last_run_utc: "2026-10-02T10:00:00Z", user: "x" }),
    fact("Amcache", { path: "C:\\Users\\x\\Downloads\\evil.exe", execution_sources: "Amcache", times_seen_in_scan: "5", signature_status: "Trusted", sha256: "AB" }),
    // no execution_sources: contributes a verdict only, matched drive-less through the device path
    fact("Run Keys", { path: "\\Device\\HarddiskVolume3\\Users\\x\\Downloads\\evil.exe", signature_status: "Untrusted" }),
    fact("Prefetch", { executable_path: "D:\\tools\\hashed.exe", execution_sources: "Prefetch", sha256: "cd" }),
    fact("Shimcache", { path: "E:\\elsewhere\\other-name.exe", sha256: "CD", signature_status: "Unsigned" }),
    fact("Prefetch", { executable_path: "C:\\Windows\\notepad.exe", execution_sources: "Prefetch" }),
    fact("Amcache", { path: "C:\\Windows\\notepad.exe", signature_status: "Trusted" }),
    fact("Prefetch", { executable_path: "C:\\apps\\lonely.exe", execution_sources: "Prefetch" }),
    fact("Amcache", { path: "C:\\apps\\lonely.exe", signature_status: "Unreadable" }), // not an answer
    fact("Amcache", { path: "C:\\apps\\other.exe", signature_status: "Untrusted" }), // a different program
    fact("UserAssist", { path: "C:\\Users\\x\\Desktop\\tool.exe" }),
    fact("Prefetch", { executable_path: "no extension here", execution_sources: "Prefetch" }),
  ];
  const by = new Map(buildPrograms(facts).rows.map((p) => [p.name, p]));
  assert.deepEqual([...by.keys()].sort(), ["evil.exe", "hashed.exe", "lonely.exe", "notepad.exe", "tool.exe"]);
  const evil = by.get("evil.exe");
  assert.equal(evil.sig, "invalid signature");
  assert.equal(evil.seen, 5);
  assert.equal(evil.runs, 4);
  assert.deepEqual([...evil.sources].sort(), ["Amcache", "Prefetch"]);
  assert.deepEqual([...evil.accounts], ["x"]);
  assert.deepEqual(evil.times, [Date.parse("2026-10-02T10:00:00Z")]);
  assert.equal(by.get("hashed.exe").sig, "unsigned", "hash join is case-insensitive");
  assert.equal(by.get("notepad.exe").sig, "signed");
  assert.equal(by.get("lonely.exe").sig, null, "renders as \"not checked\"");
  assert.equal(by.get("tool.exe").sig, null);
  assert.deepEqual([...by.get("tool.exe").sources], ["UserAssist"]);
});

// ---- Network endpoints --------------------------------------------------------------------------

const conn = (owner_command, local_address, remote_address, state, extra = {}) =>
  fact("Network Connections", { owner_command, local_address, remote_address, state, pid: "100", ...extra });
const conns = [
  conn("nginx", "0.0.0.0:80", "0.0.0.0:0", "LISTEN"),
  conn("nginx", "0.0.0.0:443", "*:*", "LISTEN"),
  conn("nginx", "[::]:8080", "", "LISTEN"),
  conn("nginx", "10.0.0.5:5000", "8.8.8.8:443", "ESTABLISHED"),
  conn("curl", "10.0.0.5:5001", "8.8.8.8:443", "ESTABLISHED"),
  conn("curl", "10.0.0.5:5002", "203.0.113.9:80", "TIME_WAIT"),
  conn("sshd", "0.0.0.0:22", null, "LISTEN"),
  conn(null, "0.0.0.0:53", "None", "LISTEN", { pid: "7" }),
  conn(null, "10.0.0.5:6000", "1.1.1.1:53", "ESTABLISHED", { pid: null }),
];

test("buildEndpoints keeps every connection fact and flags remotes at the worst tier", () => {
  const facts = [...conns,
    fact("Threat Signals", { sourceSubArtifact: "Network Connections", remote_address: "203.0.113.9:80" }, { Severity: "Medium" }),
    fact("C2 Matches", { sourceSubArtifact: "Network Connections", remote_address: "203.0.113.9:80" }, { Severity: "CriticalIoc" }),
    fact("Threat Signals", { sourceSubArtifact: "Network Connections", remote_address: "203.0.113.9:80" }, { Severity: "High" }),
    fact("Running Processes", { remote_address: "8.8.8.8:443" }),
  ];
  const ep = buildEndpoints(facts);
  assert.equal(ep.conns.length, conns.length);
  assert.deepEqual(ep.flags.get("203.0.113.9:80"), { tier: "critical", what: "C2 Matches" });
  assert.equal(ep.flags.size, 1);
  assert.deepEqual([...ep.pairs], ["test.module|Network Connections"]);
});

test("map collapses listening sockets to one node per program and shares a remote across programs", () => {
  const { left, right } = mapNodes(conns);
  assert.deepEqual(left.map((p) => p.name), ["curl", "nginx", "Program not identified", "Process 7", "sshd"]);
  const listen = right.filter((n) => n.kind === "listen");
  assert.deepEqual(listen.map((n) => [n.prog, n.facts.length]).sort(), [["Process 7", 1], ["nginx", 3], ["sshd", 1]]);
  const remotes = right.filter((n) => n.kind === "remote");
  assert.deepEqual(remotes.map((n) => n.addr), ["8.8.8.8:443", "203.0.113.9:80", "1.1.1.1:53"]);
  assert.equal(remotes[0].facts.length, 2, "nginx and curl both reach 8.8.8.8:443");
  // every socket lands in exactly one map node
  assert.equal(right.reduce((a, n) => a + n.facts.length, 0), conns.length);
});



// ---- pagination ---------------------------------------------------------------------------------

// ---- review fixes -------------------------------------------------------------------------------

test("Coverage and the Checks line share one not-evaluable rule ('10 rows' is not '0 rows')", () => {
  const rules = [
    { rule_id: "A", name: "a", found: 0, status: "scanned 10 rows, no match" },
    { rule_id: "B", name: "b", found: 0, status: "source had 0 rows" },
    { rule_id: "C", name: "c", found: 0, status: "did not run" },
  ];
  const cov = fact("Correlation Coverage", { rules: JSON.stringify(rules) });
  assert.match(checksLine(cov), /1 no match · 2 not evaluable/);
  assert.equal(rules.filter((r) => NOT_EVALUABLE.test(r.status)).length, 2);
});




test("200k instants: min/max and Programs do not overflow the stack", () => {
  const xs = Array.from({ length: 200000 }, (_, i) => i - 7);
  assert.equal(maxOf(xs), 199992);
  assert.equal(maxOf([], 1), 1);
  const base = Date.parse("2026-01-01T00:00:00Z");
  const many = Array.from({ length: 200000 }, (_, i) => new Date(base + i * 60000).toISOString()).join(", ");
  const programs = buildPrograms([fact("Prefetch", { executable_path: "C:\\x\\big.exe", execution_sources: "Prefetch", run_times_utc: many })]);
  assert.equal(programs.rows[0].times.length, 200000);
});

test("account filter: a step naming no account matches \"Unattributed\"", () => {
  assert.equal(onAccount(undefined, "Unattributed"), true);
  assert.equal(onAccount("", "Unattributed"), true);
  assert.equal(onAccount("bob", "Unattributed"), false);
  assert.equal(onAccount("bob", "all"), true);
  assert.equal(onAccount("bob", "alice"), false);
  assert.equal(onAccount(null, "all"), true);
});

test("Machine Summary's connection drawer uses the endpoints' listening test and program name", () => {
  for (const r of ["[::]:0", "*:*", "None", "0.0.0.0:0", "", null]) assert.equal(isListen({ remote_address: r }), true, String(r));
  assert.equal(isListen({ remote_address: "8.8.8.8:443", state: "ESTABLISHED" }), false);
  assert.equal(progOf({ owner_command: "None", pid: "42" }), "Process 42");
  assert.equal(progOf({ owner_command: "null", pid: "None" }), "Program not identified");
});

test("hourOf stays in 0-23 before 1970", () => {
  assert.equal(hourOf(-1), 23);
  assert.equal(hourOf(-DAY), 0);
  assert.equal(hourOf(-DAY + 36e5 * 5 + 1), 5);
  assert.equal(hourOf(36e5 * 13), 13);
});

test("IPv4-mapped IPv6 addresses resolve to their IPv4 host and place", () => {
  assert.equal(hostOf("::ffff:10.0.0.5:443"), "10.0.0.5");
  assert.equal(hostOf("[::ffff:192.168.1.2]:80"), "192.168.1.2");
  assert.equal(placeOf(hostOf("::ffff:10.0.0.5:443")), "Local network");
  assert.equal(placeOf(hostOf("[::FFFF:127.0.0.1]:80")), "This PC");
  assert.equal(placeOf(hostOf("::ffff:8.8.8.8:53")), "External");
  assert.equal(hostOf("[2001:db8::1]:443"), "2001:db8::1");
});

test("Mac programs: bundle, bare executable, version leaf and the non-stacked App Usage / launch item / shell path sources", () => {
  const rows = buildPrograms([
    fact("Process Snapshot", { image: "/Applications/Claude.app/Contents/MacOS/Claude", execution_sources: "Process Snapshot" }),
    fact("Process Snapshot", { image: "/sbin/launchd", execution_sources: "Process Snapshot" }),
    fact("Binary Integrity", { path: "/Users/x/.local/share/claude/versions/2.1.209", execution_sources: "Binary Integrity" }),
    fact("App Usage", { app: "Visual Studio Code", start_utc: "2026-10-23T17:46:19Z" }),
    fact("App Usage", { app: "Visual Studio Code", start_utc: "2026-10-23T17:50:19Z" }),
    fact("Persistence (On-Disk Catalog)", { program: null, name: "com.dropbox.updater" }),
    fact("Shell Command History", { command: "sudo /opt/tool/run.sh --x" }),
    fact("Shell Command History", { command: "ls -la" }),
    fact("Process Snapshot", { image: "/usr/libexec/distnoted", execution_sources: "Process Snapshot" }),
    fact("Shell Command History", { command: "/usr/bin/env python" }),
    fact("Process Snapshot", { image: "/usr/local/bin/brewtool", execution_sources: "Process Snapshot" }),
    fact("Process Snapshot", { image: "/System/Library/odd", execution_sources: "Process Snapshot" }, { Severity: "High" }),
  ]);
  assert.equal(rows.osShipped, 3);
  assert.equal(rows.rows.length, 6);
  const rows2 = rows.rows;
  const names = rows2.map((p) => p.label).filter((n) => n !== "odd" && n !== "brewtool").sort();
  assert.deepEqual(names, ["Claude.app", "Visual Studio Code", "com.dropbox.updater", "run.sh"]);
  assert.equal(rows2.find((p) => p.label === "Visual Studio Code").seen, 2);
});
