// Task A display maps and the round's new sentences: every map key must still name something the C# side emits.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
for (const k of ["createElement", "createElementNS"]) {
  const make = document[k];
  document[k] = (...a) => Object.assign(make(...a), { style: { setProperty() {} } });
}

const here = fileURLToPath(new URL(".", import.meta.url)), repo = join(here, "../../..");
const walk = (d) => readdirSync(d).flatMap((f) => { const p = join(d, f); return /^(bin|obj|node_modules)$/.test(f) ? [] : statSync(p).isDirectory() ? walk(p) : p.endsWith(".cs") ? [p] : []; });
const CS = ["Core", "Modules"].flatMap((m) => walk(join(repo, `src/ForenSight.${m}`))).map((p) => readFileSync(p, "utf8")).join("\n");
const SRC = (p) => readFileSync(join(here, "..", p), "utf8");
// keys of the first `const NAME = { ... }` object literal in a source file
const keysOf = (file, name) => { const m = new RegExp(`const ${name} = \\{([^\\n]*)\\};|const ${name} = \\{([\\s\\S]*?)\\n\\};`).exec(SRC(file)); return [...(m[1] ?? m[2]).matchAll(/(?:^|[,{])\s*(?:"((?:[^"\\]|\\.)+)"|([A-Za-z_][\w]*))\s*:/g)].map((x) => x[1] ?? x[2]); };

const { moduleLabel, displayName } = await import("../src/next/shell/names.js");
const { fieldValueFor, prettyEnum, spotlightName } = await import("../src/modules/field-labels.js");

test("names.js: every artifact-type alias key is a name the C# collectors emit", () => {
  const keys = keysOf("src/next/shell/names.js", "ALIAS");
  assert.ok(keys.length >= 8);
  for (const k of keys) assert.ok(CS.includes(k.replace(/\\u2014/g, "—").slice(0, 40)), `no C# source emits "${k}"`);
  assert.equal(displayName("Keyword Hit"), "Keyword Match");
  assert.equal(displayName("Something Else"), "Something Else");
});

test("names.js: every registered module id has a display name, mobile modules included", () => {
  const ids = [...CS.matchAll(/public string Id => "([a-z.]+)"/g)].map((m) => m[1]);
  assert.ok(ids.length >= 20);
  for (const id of [...ids, "mobile.ios", "mobile.ios.sysdiagnose", "mobile.android"]) assert.notEqual(moduleLabel(id), id, `${id} shows its id`);
  assert.equal(moduleLabel("mobile.ios"), "iPhone");
  assert.equal(moduleLabel("mobile.ios.sysdiagnose"), "iPhone Sysdiagnose");
  assert.equal(moduleLabel("mobile.android"), "Android Phone");
  assert.ok(["mobile.ios", "mobile.android", "mobile.ios.sysdiagnose"].every((id) => CS.includes(`"${id}"`)));
});

test("field-labels: PII entity enum names map ids the engine really emits", () => {
  const keys = keysOf("src/modules/field-labels.js", "ENUM_NAMES");
  assert.ok(keys.length > 30);
  for (const k of keys) if (!["USER_PROCESS", "BOOT_TIME"].includes(k)) assert.ok(CS.includes(`"${k}"`), `no C# source emits "${k}"`);
  assert.equal(prettyEnum("IN_AADHAAR"), "Aadhaar Number");
  assert.equal(prettyEnum("SOME_NEW_ID"), "Some New Id");
  assert.equal(prettyEnum("plain"), "plain");
});

test("field-labels: confidence, check-result and match-kind values decode to plain words", () => {
  assert.equal(fieldValueFor("confidence", "validated: checksum + label"), "Validated · checksum, label");
  assert.equal(fieldValueFor("confidence", "weak:"), "Weak");
  for (const k of ["pattern+checksum+context", "pattern+context", "pattern+checksum", "pattern"]) assert.ok(CS.includes(`"${k}"`), `no C# source emits "${k}"`);
  assert.equal(fieldValueFor("confidenceTier", "pattern+checksum"), "Valid Checksum");
  for (const k of ["keyword", "hash", "regex", "yara", "crypto-watchlist"]) assert.ok(CS.includes(`"${k}"`), `no C# source emits matchKind "${k}"`);
  assert.equal(fieldValueFor("matchKind", "crypto-watchlist"), "Crypto Address Watchlist");
});

test("field-labels: Spotlight property keys read as plain labels, unknown ones are split into words", () => {
  assert.equal(spotlightName("_kMDItemDurationSeconds"), "Duration (s)");
  assert.equal(spotlightName("kMDItemTextContentLanguage"), "Text Language");
  assert.equal(spotlightName("kMDItemSomeNewThing"), "Some New Thing");
});

test("critical.js: list names cover the shipped keyword and pattern lists", async () => {
  const keys = keysOf("src/next/screens/critical.js", "LIST");
  const lists = ["keywords", "keywords-regex"].flatMap((d) => readdirSync(join(repo, "sidecar", d))).map((f) => f.replace(/\.(high|medium|low)?\.?txt$/, ""));
  for (const k of keys) assert.ok(lists.includes(k), `LIST key ${k} matches no shipped list`);
  for (const l of lists.filter((l) => l !== "financial-accounts")) assert.ok(keys.includes(l), `list ${l} has no plain name in critical.js`);
});

test("Search: the acquisition source label is not searchable text, other fields are", async () => {
  const { blobFor } = await import("../src/next/screens/search.js");
  const f = { ModuleId: "mobile.ios", SubArtifact: "Messages", Fields: { source: "iTunes Backup", body: "hello there", n: 5, gone: null } };
  const b = blobFor(f);
  assert.ok(!b.includes("backup") && !b.includes("itunes"));
  assert.ok(b.includes("hello there") && b.includes("mobile.ios") && b.includes("messages") && b.includes("5"));
  assert.ok(blobFor({ ModuleId: "x", SubArtifact: "y", Fields: { source: "Chrome history" } }).includes("chrome history"));
});

const { parseFinding } = await import("../src/modules/correlation.js");
const { describe, RULE_INFO } = await import("../src/modules/correlation-display.js");
const mk = (rule, steps) => parseFinding({ SubArtifact: "Correlated Finding", Severity: "High", Fields: { rule_id: rule, finding_id: `${rule}#1`, title: "engine prose: ignored", steps: JSON.stringify(steps) } });

test("Correlated Findings: every phone rule the engine emits has a plain title and sentence", () => {
  const ids = [...new Set([...CS.matchAll(/COR-PH\d+-01/g)].map((m) => m[0]))];
  assert.ok(ids.length >= 12);
  for (const id of ids) assert.ok(RULE_INFO[id], `${id} has no RULE_INFO entry`);
});

test("Correlated Findings: representative phone sentences", () => {
  const d = (rule, steps) => describe(mk(rule, steps), () => undefined);
  const wipe = d("COR-PH23-01", [{ step: "Installed", item: "Shreddit" }, { step: "Used", item: "Shreddit" }]);
  assert.equal(wipe.title, "Wipe Tool Installed, Then Used — Shreddit");
  assert.equal(wipe.summary, "Shreddit is a wipe tool that was installed and then used.");
  const tor = d("COR-PH7-01", [{ step: "Installed", item: "Orbot" }]);
  assert.equal(tor.summary, "Orbot is an anonymity app that was installed and then used.");
  assert.equal(d("COR-PH17-01", [{ step: "Used", item: "Signal" }]).summary, "Signal was used with no install record.");
  assert.equal(d("COR-PH6-01", [{ step: "Call", item: "+919000000000" }]).title, "Payment to Caller — +919000000000");
  const link = d("COR-PH5-01", [{ step: "Message received", item: "+91900" }, { step: "Link opened", item: "https://www.example.com/x?y=1" }]);
  assert.match(link.summary, /sent a link to example\.com/);
  assert.match(d("COR-PH5-01", [{ step: "Link opened", item: "not a url" }]).summary, /sent a link/);
  assert.equal(d("COR-PH1-01", [{ step: "Code received", item: "BANK" }]).title, "One-Time Code Passed On — BANK");
  assert.equal(d("COR-PH11-01", [{ step: "Sent", item: "a.jpg" }]).summary, "Media on a hash list was sent on.");
});
