// P4 Correlation and Machine Summary pages: the pure logic behind findings, Checks, Programs, Endpoints, paging and pinch.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub, findAll } from "./dom-stub.mjs";

installDomStub();
// the shared stub lacks style and append(), which the endpoints card uses
for (const k of ["createElement", "createElementNS"]) {
  const make = document[k];
  document[k] = (...a) => { const n = make(...a); return Object.assign(n, { style: { setProperty() {} }, append: (...c) => c.forEach((x) => n.appendChild(x)) }); };
}
globalThis.requestAnimationFrame = () => 0;

const { parseFinding, checksLine } = await import("../src/modules/correlation.js");
const { buildPrograms } = await import("../src/modules/correlation-summary.js");
const { buildEndpoints, mapNodes, renderEndpoints } = await import("../src/modules/correlation-endpoints.js");
const { pager, onPinch } = await import("../src/modules/correlation-ui.js");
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
  assert.equal(f.title, "Untitled finding");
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
  assert.equal(line, "Checks: 7 rules · 2 found · 2 no match · 3 not evaluable · 1 unlinked signal");
  const [, n, found, none, notEval] = line.match(/(\d+) rules · (\d+) found · (\d+) no match · (\d+) not evaluable/).map(Number);
  assert.equal(found + none + notEval, n);
});

test("Checks line degrades on a missing record or a broken rules blob", () => {
  assert.match(checksLine(null), /no Correlation Coverage record/);
  assert.equal(checksLine(fact("Correlation Coverage", { rules: "[oops" })), "Checks: 0 rules · 0 found · 0 no match · 0 not evaluable · 0 unlinked signals");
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
  assert.deepEqual(left.map((p) => p.name), ["curl", "nginx", "owner not resolved", "pid 7", "sshd"]);
  const listen = right.filter((n) => n.kind === "listen");
  assert.deepEqual(listen.map((n) => [n.prog, n.facts.length]).sort(), [["nginx", 3], ["pid 7", 1], ["sshd", 1]]);
  const remotes = right.filter((n) => n.kind === "remote");
  assert.deepEqual(remotes.map((n) => n.addr), ["8.8.8.8:443", "203.0.113.9:80", "1.1.1.1:53"]);
  assert.equal(remotes[0].facts.length, 2, "nginx and curl both reach 8.8.8.8:443");
  // every socket lands in exactly one map node
  assert.equal(right.reduce((a, n) => a + n.facts.length, 0), conns.length);
});

test("the endpoints table has one row per connection fact, listening ones included", () => {
  const card = document.createElement("div");
  renderEndpoints(card, { endpoints: buildEndpoints(conns), truncations: [], findingById: new Map(), openRecord() {}, expand() {} });
  const rows = findAll(card, "tr").filter((r) => r.className === "cor-link");
  assert.equal(rows.length, conns.length);
});

// ---- pagination ---------------------------------------------------------------------------------

const row = () => { const c = new Set(); return { c, classList: { toggle: (n, on) => (on ? c.add(n) : c.delete(n)) } }; };
const visible = (rows) => rows.map((r, i) => (r.c.has("page-hidden") ? -1 : i)).filter((i) => i >= 0);

test("pager shows 25 rows a page and moves between pages within bounds", () => {
  const rows = Array.from({ length: 60 }, row), scroller = { scrollTop: 99 };
  const controls = pager(rows, scroller);
  const [prev, label, next] = controls.children;
  assert.deepEqual(visible(rows), Array.from({ length: 25 }, (_, i) => i));
  assert.equal(scroller.scrollTop, 0);
  assert.equal(label.textContent, "Page 1 of 3 · 60 rows");
  assert.equal(prev.disabled, true);
  next.dispatch("click");
  next.dispatch("click");
  next.dispatch("click"); // past the end stays on the last page
  assert.deepEqual(visible(rows), Array.from({ length: 10 }, (_, i) => 50 + i));
  assert.equal(label.textContent, "Page 3 of 3 · 60 rows");
  assert.equal(next.disabled, true);
  prev.dispatch("click");
  assert.equal(visible(rows)[0], 25);
});

test("pager returns no controls for one page or none", () => {
  const rows = Array.from({ length: 25 }, row);
  assert.equal(pager(rows, null), null);
  assert.equal(visible(rows).length, 25);
  assert.equal(pager([], null), null);
});

// ---- pinch vs wheel -----------------------------------------------------------------------------

function pinchNode() {
  const on = {}, calls = [];
  onPinch({ addEventListener: (t, fn, opts) => (on[t] = { fn, opts }) }, (...a) => calls.push(a));
  const wheel = (e) => { let prevented = false; on.wheel.fn({ clientX: 5, clientY: 6, ...e, preventDefault: () => (prevented = true) }); return prevented; };
  return { on, calls, wheel };
}

test("ctrl+wheel (trackpad pinch) zooms about the pointer; a plain wheel scrolls", () => {
  const { on, calls, wheel } = pinchNode();
  assert.equal(on.wheel.opts.passive, false, "must be non-passive to stop the browser zoom");
  assert.equal(wheel({ ctrlKey: false, deltaY: -100 }), false);
  assert.equal(calls.length, 0);
  assert.equal(wheel({ ctrlKey: true, deltaY: -10 }), true);
  assert.equal(calls.length, 1);
  assert.ok(Math.abs(calls[0][0] - Math.exp(0.1)) < 1e-9);
  assert.deepEqual(calls[0].slice(1), [5, 6]);
});

test("a ctrl+wheel mouse notch is capped to one step either way", () => {
  const { calls, wheel } = pinchNode();
  wheel({ ctrlKey: true, deltaY: -1000 });
  wheel({ ctrlKey: true, deltaY: 1000 });
  assert.deepEqual(calls.map((c) => c[0]), [1.5, 0.67]);
});

test("two-finger touch pinch zooms by the distance ratio; one finger does not", () => {
  const { on, calls } = pinchNode();
  const t = (x0, x1) => [{ clientX: x0, clientY: 0 }, { clientX: x1, clientY: 0 }];
  on.touchstart.fn({ touches: t(0, 100) });
  on.touchmove.fn({ touches: t(0, 150), preventDefault() {} });
  assert.deepEqual(calls, [[1.5, 75, 0]]);
  on.touchstart.fn({ touches: [{ clientX: 0, clientY: 0 }] });
  on.touchmove.fn({ touches: [{ clientX: 9, clientY: 0 }], preventDefault() {} });
  assert.equal(calls.length, 1);
});
