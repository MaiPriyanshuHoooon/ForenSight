// usage: node scripts/make-chat-fixture.mjs [out.html] [bigChatSize]  -- synthetic WhatsApp payload for the chat view check (no real data)
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const outFile = process.argv[2] ?? path.join(os.tmpdir(), "chat-fixture.html");
const BIG = Number(process.argv[3] ?? 40000), SMALL = 400;
const M = "mobile.ios", facts = [];
let t0 = Date.parse("2026-01-01T00:00:00Z");
const rnd = (() => { let s = 7; return () => (s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32; })();
const words = "alpha beta gamma delta lorem ipsum dolor sit amet see you later ok thanks meeting tomorrow".split(" ");
const text = () => Array.from({ length: 1 + Math.floor(rnd() * (rnd() < 0.1 ? 60 : 12)) }, () => words[Math.floor(rnd() * words.length)]).join(" ");
function chat(id, n, group) {
  for (let i = 0; i < n; i++) {
    const out = rnd() < 0.45, r = rnd(), f = { timestamp_utc: new Date(t0 + i * 61000 + id).toISOString(), direction: out ? "outgoing" : "incoming", chat_name: group ? `Group ${id}` : `Person ${id}`, chat_type: group ? "group" : "individual", thread_id: `wa:${id}`, app: "WhatsApp", record_id: `wa:${id}-${i}`, message_type: "Text", body: text() };
    if (!group) { f.counterpart = `+1555000${String(id).padStart(4, "0")}`; f.counterpart_name = `Person ${id}`; }
    else if (!out) { f.counterpart = `+1555999${i % 5}`; f.counterpart_name = `Member ${i % 5}`; }
    if (r < 0.03) { f.message_type = "Deleted for everyone"; f.deleted = "true"; delete f.body; }
    else if (r < 0.06) { f.message_type = "Image"; f.attachment_names = `IMG_${i}.jpg`; f.attachment_type = "image/jpeg"; f.attachment_size_bytes = "245000"; }
    else if (r < 0.07) { f.message_type = "Location"; f.gps_latitude = "12.97"; f.gps_longitude = "77.59"; delete f.body; }
    const fact = { ModuleId: M, SubArtifact: "WhatsApp Messages", Classification: "UserArtifact", Fields: f };
    if (i % 997 === 0) { fact.Severity = "Medium"; }
    facts.push(fact);
  }
  if (group) for (let i = 0; i < 5; i++) facts.push({ ModuleId: M, SubArtifact: "WhatsApp Group Events", Classification: "UserArtifact", Fields: { timestamp_utc: new Date(t0 + i * 3600000).toISOString(), action: "added", counterpart_name: "Admin", affected_members: "Member 1", chat_name: `Group ${id}`, chat_type: "group", thread_id: `wa:${id}`, record_id: `wa:e${id}-${i}`, app: "WhatsApp" } });
  else facts.push({ ModuleId: M, SubArtifact: "WhatsApp Calls", Classification: "UserArtifact", Fields: { timestamp_utc: new Date(t0 + 90000000).toISOString(), direction: "missed", counterpart: `+1555000${String(id).padStart(4, "0")}`, call_type: "voice", app: "WhatsApp", record_id: `wa:c${id}` } });
}
chat(1, BIG, false); chat(2, 3000, true);
for (let i = 3; i < 3 + SMALL; i++) chat(i, 5 + Math.floor(rnd() * 80), i % 7 === 0);
for (let i = 0; i < 30; i++) facts.push({ ModuleId: M, SubArtifact: "Messages", Classification: "UserArtifact", Fields: { timestamp_utc: new Date(t0 + i * 90000).toISOString(), direction: i % 2 ? "outgoing" : "incoming", counterpart: "+15557770001", body: `sms ${i}`, thread_id: "7", app: "SMS", record_id: `s${i}` } });
// Writes a complete report.html: shell island + one module island, gzip+base64 as the data contract says.
import zlib from "node:zlib";
const enc = (v) => zlib.gzipSync(Buffer.from(JSON.stringify(v))).toString("base64");
const counts = new Map(); for (const f of facts) counts.set(f.SubArtifact, (counts.get(f.SubArtifact) ?? 0) + 1);
const shell = {
  ScanMetadata: { ToolVersion: "test", ScanStartUtc: "2026-07-15T14:30:00+00:00", ScanEndUtc: "2026-07-15T14:34:12+00:00", HostOs: "MacOS", PrivilegeLevel: "Standard", DisplayTimeZone: "UTC",
    ModulesRun: [{ Id: M, DisplayName: "iPhone", IncompleteReason: null, NotRun: false, IsAnalyzer: false }],
    SubArtifactStats: [...counts].map(([SubArtifact, Count]) => ({ ModuleId: M, SubArtifact, Count, CompleteCount: Count, Low: Count, Medium: 0, High: 0, Critical: 0, HasMatchKind: false })),
    EvidenceSource: { Kind: "iPhone", Model: "Synthetic", ExtractionType: "Logical" } },
  FootprintEntries: [], Truncations: [{ ModuleId: M, SubArtifact: "WhatsApp Messages", Carried: 5000, Total: 13219, PerSource: "split across 402 chats", View: null }], ModuleIslands: [{ ModuleId: M, ElementId: "forensight-data-m0" }],
};
const tpl = fs.readFileSync(new URL("../dist-next/template.html", import.meta.url), "utf8");
const html = tpl.replace("__FORENSIGHT_DATA_JSON__", () => `${enc(shell)}</script><script id="forensight-data-m0" type="application/json">${enc(facts)}`);
fs.writeFileSync(outFile, html);
fs.writeFileSync(outFile + ".synthetic", "forensight-synthetic-chat");
console.log(facts.length, "facts ->", outFile);
