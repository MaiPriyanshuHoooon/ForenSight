// usage: node --import ./test/register-assets.mjs scripts/make-smoke-fixture.mjs [out.html]  -- one small synthetic module covering every sub-artifact any alternate view claims
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
const { VIEWS, viewsFor } = await import("../src/modules/alt-views/registry.js");
const outFile = process.argv[2] ?? path.join(os.tmpdir(), "smoke-fixture.html");
const M = "smoke.mod", facts = [], map = {};
const subs = [...new Set(VIEWS.flatMap((v) => v.subArtifacts))];
const t0 = Date.parse("2026-03-01T08:00:00Z");
subs.forEach((sub, si) => {
  const win = viewsFor(M, sub)[0];
  if (win) map[sub] = win.id;
  for (let i = 0; i < 14; i++) {
    const ts = new Date(t0 + (si * 14 + i) * 3600000 * 5).toISOString();
    facts.push({ ModuleId: M, SubArtifact: sub, Classification: "UserArtifact", Severity: i === 3 ? "Medium" : null, Fields: {
      timestamp_utc: ts, last_run_times_utc: ts, last_execution_utc: ts, last_executed_utc: ts, key_last_write_utc: ts, first_event_utc: ts, time_created_utc: ts, realtime_utc: ts, event_time: ts, start_utc: ts, first_seen_utc: ts, last_run_utc: ts, start_time_utc: ts, visit_time_utc: ts, last_modified_utc: ts, created_utc: ts,
      path: `/home/u/dir${i % 3}/file${i}.txt`, name: `item ${i}`, user: i % 2 ? "alice" : "bob", pid: String(100 + i), ppid: String(i ? 100 + (i >> 1) : 1), process_name: `proc${i % 4}`, command: `cmd --flag ${i}`,
      command_line: `/usr/bin/tool --opt ${i}`, url: `https://example.test/p${i}`, title: `Title ${i}`, domain: `example${i % 3}.test`, remote_address: `10.0.0.${i}`, remote_port: String(443), local_port: String(50000 + i), protocol: "tcp", state: "ESTABLISHED",
      package: `com.example.app${i}`, application: `App ${i}`, app: "WhatsApp", direction: i % 2 ? "incoming" : "outgoing", counterpart: `+1555000${i}`, counterpart_name: `Person ${i % 4}`, duration_seconds: String(i * 7), call_type: "voice", answered: "true",
      body: `text body ${i}`, text_content: `document text ${i}`, size_bytes: String(1000 * i), source_file: "/var/log/x", record_id: `r${si}-${i}`, thread_id: `t${i % 3}`, group_name: `Group ${i % 2}`, chat_name: `Group ${i % 2}`, members: "Person 1; Person 2",
      ssid: `net${i}`, device_name: `dev${i}`, vendor: "Acme", serial: `S${i}`, matchedValue: `val${i}`, matchKind: "keyword", entityType: "KEYWORD", sourceModuleId: M, sourceSubArtifact: "Notes", fieldName: "body", finding_refs: i === 3 ? "F1" : null,
      location: "Startup", status: "enabled", unit: `svc${i}.service`, schedule: "daily", run_as: "root", target: `/opt/bin/run${i}`, title_text: `Note ${i}`, folder: "Inbox", account_name: `acct${i}`, phone_numbers: `+1555000${i}`, email: `p${i}@example.test`,
    } });
  }
});
const enc = (v) => zlib.gzipSync(Buffer.from(JSON.stringify(v))).toString("base64");
const counts = new Map(); for (const f of facts) counts.set(f.SubArtifact, (counts.get(f.SubArtifact) ?? 0) + 1);
const shell = { ScanMetadata: { ToolVersion: "test", ScanStartUtc: "2026-07-15T14:30:00+00:00", ScanEndUtc: "2026-07-15T14:34:12+00:00", HostOs: "Linux", PrivilegeLevel: "Standard", DisplayTimeZone: "UTC",
  ModulesRun: [{ Id: M, DisplayName: "Smoke", IncompleteReason: null, NotRun: false, IsAnalyzer: false }],
  SubArtifactStats: [...counts].map(([SubArtifact, Count]) => ({ ModuleId: M, SubArtifact, Count, CompleteCount: Count, Low: Count, Medium: 0, High: 0, Critical: 0, HasMatchKind: false })) },
  FootprintEntries: [], Truncations: [], ModuleIslands: [{ ModuleId: M, ElementId: "forensight-data-m0" }] };
const tpl = fs.readFileSync(new URL("../dist-next/template.html", import.meta.url), "utf8");
fs.writeFileSync(outFile, tpl.replace("__FORENSIGHT_DATA_JSON__", () => `${enc(shell)}</script><script id="forensight-data-m0" type="application/json">${enc(facts)}`));
fs.writeFileSync(outFile + ".map.json", JSON.stringify({ fixture: "forensight-synthetic-smoke", map }));
console.log(subs.length, "sub-artifacts,", facts.length, "facts");
