// Banned words over every user-visible string in next/dash/verdict.js (and the WORDS table in modules/verdict-hero.js); mirrors CorrelationLayersTests.Banned plus the verdict-only extension (gateway triage-verdict.md section 6.8).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const BANNED = ["suggests", "indicates", "consistent with", "supports", "malicious", "suspect", "possessed", "exfiltrated", "deliberately", "because", "in order to"];
const VERDICT_ONLY = ["clean", "safe", "innocent", "guilty", "likely", "probability", "criminal"];

test("verdict.js user-visible strings carry no banned word", () => {
  const src = readFileSync(new URL("../src/next/dash/verdict.js", import.meta.url), "utf8").replace(/^\s*\/\/.*$/gm, "");
  const strings = [...src.matchAll(/"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`/g)].map((m) => m[1] ?? m[2]).filter((s) => /[A-Za-z]{3,} [A-Za-z]{2,}/.test(s));
  assert.ok(strings.length > 20, "string extraction found the file's text");
  for (const s of strings) for (const w of [...BANNED, ...VERDICT_ONLY]) assert.ok(!new RegExp(`\\b${w}\\b`, "i").test(s), `banned word '${w}' in: ${s}`);
});

const { AREA_NAME, INDICATOR_HEADING, indicatorHeading, parseVerdict, reasonDetail, shortGap, tidyCited, headingFor, flagKind, groupCited } = await import("../src/modules/verdict-hero.js");
const CS = readFileSync(new URL("../../ForenSight.Modules/analyzers/CorrelationVerdict.cs", import.meta.url), "utf8");

test("tripwire: every indicator id and area key in CorrelationVerdict.cs has a display name", () => {
  const ids = [...CS.matchAll(/new\("([a-z0-9@-]+)", /g)].map((m) => m[1]);
  assert.ok(ids.length > 30, "indicator table parsed");
  for (const id of ids) assert.ok(INDICATOR_HEADING[id] || id.startsWith("yara"), `no heading for indicator '${id}'`);
  const line = /private const string Comp = ([^;]+);/.exec(CS)[1];
  const keys = [...line.matchAll(/"([a-z]+)"/g)].map((m) => m[1]);
  assert.equal(keys.length, 5);
  for (const k of keys) assert.ok(AREA_NAME[k], `no area name for '${k}'`);
  assert.equal(indicatorHeading("yara@money"), "File Matches a YARA Rule");
});

const V0 = (lenses, reasons) => parseVerdict({ Fields: { verdict: "SEIZE", lenses: JSON.stringify(lenses), reasons: JSON.stringify(reasons) } });
test("parseVerdict applies the area and heading maps and keeps the payload name for an unknown key", () => {
  const V = V0([{ key: "compromise", name: "Compromise", indicators: [{ id: "dropper", label: "Program arrived and ran" }] }, { key: "zzz", name: "Other", indicators: [{ id: "zzz-new", label: "Raw label" }] }], [{ reason_id: "anon", text: "x" }]);
  assert.equal(V.lenses[0].name, "Malware and Unauthorised Access");
  assert.equal(V.lenses[0].indicators[0].label, "Downloaded Program Was Run");
  assert.equal(V.lenses[1].name, "Other");
  assert.equal(V.lenses[1].indicators[0].label, "Raw label");
  assert.equal(V.reasons[0].heading, "Tor or Anonymity Tool Used");
});

test("reasonDetail uses the first linked finding title with paths shortened, then +N more", () => {
  const V = V0([], []), titles = new Map([["F#1", { title: "Script downloaded and ran: p5tool (priyanshu)" }], ["F#2", { title: "Flagged file arrived from outside: /Users/x/Downloads/a b.docx (account not recorded)" }]]);
  assert.equal(reasonDetail(V, { reason_id: "dropper", finding_ids: ["F#1", "F#2"] }, titles), "p5tool (priyanshu) +1 more");
  assert.equal(reasonDetail(V, { reason_id: "flagged-act", finding_ids: ["F#2"] }, titles), "a b.docx");
});

test("reasonDetail tidies cited text: Tor bridges, torrent names, wiper tool, VPN, path and wallet address", () => {
  const ind = (id, rows, ...texts) => ({ id, rows, cited: texts.map((text) => ({ module: "m", sub_artifact: "S", text })) });
  const V = V0([{ key: "a", name: "A", indicators: [
    ind("anon", 1, "bridge transports: obfs4, snowflake, Tor last wrote its state at 2026-08-20T09:02:11.0000000Z"),
    ind("torrent-seeding", 2, "'Ubuntu 26.04' share ratio 2.231; 'private-collection' share ratio 5.333"),
    ind("wiper-freespace", 1, "BleachBit, config last written 2026-08-27T04:24:44Z"),
    ind("vpn", 4, "OpenVPN → mullvad.net; WireGuard → protonvpn.net"),
    ind("tor-present", 2, "/Users/p/Library/Application Support/TorBrowser-Data"),
    ind("watchlist", 5, "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", "0x742d35cc6634c0532925a3b844bc454e4438f44e")] }], []);
  const d = (id) => reasonDetail(V, { reason_id: id, finding_ids: [] }, new Map());
  assert.equal(d("anon"), "Bridges: obfs4, snowflake");
  assert.equal(d("torrent-seeding"), "Ubuntu 26.04 +1 more");
  assert.equal(d("wiper-freespace"), "BleachBit");
  assert.equal(d("vpn"), "mullvad.net +1 more");
  assert.equal(d("tor-present"), "TorBrowser-Data \u00b7 2 matches");
  assert.equal(d("watchlist"), "0x742d…f44e \u00b7 5 matches");
  assert.deepEqual(tidyCited({ sub_artifact: "Persistence (cron)", text: "Persistence (cron)" }), []);
});

test("shortGap reads both the older and the current not-examined wording", () => {
  const lab = (id) => ({ "crossplatform.filecategory": "File Categories" })[id] ?? id;
  const pairs = [
    ["2,156 content hit(s) outside user document folders not scored (app data: 1,430).", "2,156 matches outside user folders"],
    ["2,156 content matches outside user document folders were not scored (app data: 1,430).", "2,156 matches outside user folders"],
    ["1 content match outside user document folders were not scored (tool cache: 1).", "1 match outside user folders"],
    ["2 row(s) from ForenSight's own run (its process, binary and output folder) were not scored.", "2 artifacts from the scan's own run"],
    ["2 artifacts from the scan's own run were not scored.", "2 artifacts from the scan's own run"],
    ["No C2 indicator list was loaded.", "C2 list not loaded"],
    ["No command-and-control (C2) indicator list was loaded.", "C2 list not loaded"],
    ["No known-bad hash set was loaded.", "Hash list not loaded"],
    ["No known-bad hash list was loaded.", "Hash list not loaded"],
    ["No usable YARA rules were loaded (rules and the yara binary must both be present).", "YARA rules not loaded"],
    ["No crypto address watchlist was loaded.", "Wallet watchlist not loaded"],
    ["No keyword list was loaded.", "Keyword list not loaded"],
    ["RAM was not captured.", "RAM not captured"],
    ["The file-category scan did not run: installed tools were not examined.", "File Categories not run"],
    ["The file-category scan failed: installed tools were not examined.", "File Categories failed"],
    ["Browser Data: 5,000 of 9,120 rows shown in this report; the rest are in facts.json", "Browser Data: 5,000 of 9,120 rows shown"],
  ];
  for (const [t, want] of pairs) assert.equal(shortGap(t, lab), want, t);
  const odd = shortGap("A completely different sentence that goes on for far longer than the forty-eight character limit allows.");
  assert.ok(odd.length <= 48 && !odd.endsWith("…"), odd);
});

const flagF = (rule, sub, path) => ({ rule_id: rule, title: "x", steps: JSON.stringify([{ step: "Flagged file", sub_artifact: sub, item: path }, { step: "Arrived", sub_artifact: "Downloads", item: path }]) });
test("a flagged-file reason is named from its findings' steps and detailed from the matched artifact", () => {
  const by = new Map([["A", flagF("COR-FLAGIN-01", "Keyword Hit", "/u/Downloads/insurance.pdf")], ["B", flagF("COR-FLAGIN-01", "Keyword Hit", "/u/Downloads/x.docx")], ["C", flagF("COR-P2PSHARE-01", "Hash Match", "/u/t/y.rar")]]);
  assert.equal(headingFor("flagged-act", "x", ["A", "B", "C"], by), "Downloaded File Matches Keyword List");
  assert.equal(headingFor("flagged-act", "x", ["C"], by), "File Shared by Torrent Matches Hash List");
  assert.equal(headingFor("flagged-act", "x", [], by), "File Matching a Loaded List Downloaded, Opened or Shared");
  assert.equal(flagKind(flagF("COR-CLOUDHIT-01", "YARA Hit", "/a/b")).action, "File in Cloud-Sync Folder");
  const hit = { Fields: { path: "/u/Downloads/insurance.pdf", matchedValue: "policy number", listName: "case-terms" } };
  const V = V0([], []);
  assert.equal(reasonDetail(V, { reason_id: "flagged-act", finding_ids: ["A", "B"] }, by, () => hit), "insurance.pdf \u00b7 keyword 'policy number' (list case-terms) +1 more");
});

test("groupCited groups by module and type, drops the type prefix, and dedupes values (hex without case)", () => {
  const c = (module, sub_artifact, text) => ({ module, sub_artifact, text });
  const g = groupCited([c("m", "Keyword Hit", "0x742dAA"), c("m", "Keyword Hit", "Keyword Hit: 0x742daa"), c("m", "Keyword Hit", " 0x742dAA "), c("m", "Keyword Hit", "other"), c("n", "Downloads", "Downloads: /a/b.exe"), c("n", "Cron", "Cron")]);
  assert.equal(g.total, 3);
  assert.deepEqual(g.groups.map((x) => [x.sub, x.items]), [["Keyword Hit", ["0x742dAA", "other"]], ["Downloads", ["/a/b.exe"]]]);
  assert.equal(g.subs.length, 3);
});
