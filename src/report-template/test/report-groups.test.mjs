// Phone report grouping: collector sub-artifacts are filed under parent report modules; WhatsApp is its own module.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub, findAll } from "./dom-stub.mjs";

installDomStub();
globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { reportModuleOf, regroupShell } = await import("../src/modules/data.js");
const { renderCommunications } = await import("../src/modules/phone.js");
const { buildPhoneDataset } = await import("../src/modules/phone-data.js");
const { parseFinding } = await import("../src/modules/correlation.js");
const { renderFilterSearch } = await import("../src/modules/filter-search.js");
const groups = (await import("../src/modules/report-groups.json", { with: { type: "json" } })).default;

test("iPhone and Android sub-artifacts map to the agreed parents; sysdiagnose and unknown names stay with the collector", () => {
  const want = { Device: "OS Artifacts", "Installed Applications": "OS Artifacts", "Crash Logs": "OS Artifacts", "Browsing History": "Browser Data", Messages: "Messages & Calls", "Call Log": "Messages & Calls",
    "WhatsApp Messages": "WhatsApp", "WhatsApp Calls": "WhatsApp", "WhatsApp Group Events": "WhatsApp", "WhatsApp Group Summary": "WhatsApp", Photos: "Photos", Notes: "Notes" };
  for (const [sub, name] of Object.entries(want)) assert.equal(groups.parents[reportModuleOf("mobile.ios", sub)], name, sub);
  assert.equal(groups.parents[reportModuleOf("mobile.android", "Messages")], "Messages & Calls");
  assert.equal(reportModuleOf("mobile.ios.sysdiagnose", "Process Activity"), null);
  assert.equal(reportModuleOf("mobile.ios", "Nothing Here"), null);
  assert.equal(reportModuleOf("windows.artifacts", "Messages"), null);
  assert.ok(Object.keys(groups.parents).every((id) => id.includes("/")), "parent ids cannot collide with a laptop module id");
});

test("regroupShell files stats, truncations and the module list under the parents and keeps the collector list", () => {
  const meta = {
    ModulesRun: [{ Id: "mobile.ios", DisplayName: "iPhone" }, { Id: "mobile.ios.sysdiagnose", DisplayName: "Sysdiagnose" }],
    SubArtifactStats: [{ ModuleId: "mobile.ios", SubArtifact: "Device" }, { ModuleId: "mobile.ios", SubArtifact: "WhatsApp Messages" }, { ModuleId: "mobile.ios", SubArtifact: "Messages" },
      { ModuleId: "mobile.ios", SubArtifact: "Odd One" }, { ModuleId: "mobile.ios.sysdiagnose", SubArtifact: "Process Activity" }],
  };
  const shell = { ScanMetadata: meta, Truncations: [{ ModuleId: "mobile.ios", SubArtifact: "Messages" }] };
  regroupShell(shell);
  assert.deepEqual(meta.ModulesRun.map((m) => m.DisplayName), ["iPhone", "OS Artifacts", "Messages & Calls", "WhatsApp", "Sysdiagnose"]);
  assert.deepEqual(meta.SubArtifactStats.map((s) => s.ModuleId), ["mobile.ios/os", "mobile.ios/whatsapp", "mobile.ios/comms", "mobile.ios", "mobile.ios.sysdiagnose"]);
  assert.equal(shell.Truncations[0].ModuleId, "mobile.ios/comms");
  assert.equal(meta.ModulesRunCollectors.length, 2);
});

test("a WhatsApp chat is still a Communications thread and its calls link to their own page", () => {
  const base = { ModuleId: "mobile.ios/whatsapp", CollectorModuleId: "mobile.ios" };
  const facts = [
    { ...base, SubArtifact: "WhatsApp Messages", Fields: { thread_id: "wa:1", body: "hello there", direction: "incoming", app: "WhatsApp", counterpart: "+10000000001", timestamp_utc: "2026-10-28T15:08:18Z" } },
    { ...base, SubArtifact: "WhatsApp Calls", Fields: { app: "WhatsApp", counterpart: "+10000000001", direction: "incoming", timestamp_utc: "2026-10-28T15:10:18Z", duration_seconds: "30" } },
  ];
  const c = document.createElement("div");
  renderCommunications(c, { facts });
  assert.match(c.textContent, /hello there/);
  const link = findAll(c, "a").find((a) => /WhatsApp Calls/.test(a.textContent ?? ""));
  assert.match(String(link.href ?? link.getAttribute("href")), /^#sub-mobile-ios-whatsapp-whatsapp-calls$/);
  const ds = buildPhoneDataset(facts);
  assert.ok(!ds.empty);
  assert.equal(ds.CALLS.length, 1);
  assert.equal(ds.EV.filter((e) => e.m).length, 1);
});

test("a correlation step names the report module that now holds its sub-artifact", () => {
  const fact = { ModuleId: "analyzers.correlation", SubArtifact: "Correlated Finding", Fields: { steps: JSON.stringify([{ module: "mobile.ios", sub_artifact: "WhatsApp Messages" }, { module: "windows.artifacts", sub_artifact: "Prefetch" }]) } };
  assert.deepEqual(parseFinding(fact).steps.map((s) => s.module), ["mobile.ios/whatsapp", "windows.artifacts"]);
});

test("Filter Search offers no Correlation Records module chip", () => {
  const facts = [{ ModuleId: "analyzers.correlation", SubArtifact: "Activity Day", Fields: { a: "x" } }, { ModuleId: "mobile.ios/os", SubArtifact: "Device", Fields: { a: "y" } }, { ModuleId: "mobile.ios/browser", SubArtifact: "Browsing History", Fields: { a: "z" } }];
  const c = document.createElement("div");
  try { renderFilterSearch(c, { facts, modules: [{ Id: "mobile.ios/os", DisplayName: "OS Artifacts" }, { Id: "mobile.ios/browser", DisplayName: "Browser Data" }] }); } catch { /* the stub has no live input; the chips are already built */ }
  const chips = findAll(c, "button").map((b) => b.textContent);
  assert.ok(chips.some((t) => /OS Artifacts/.test(t)));
  assert.ok(!chips.some((t) => /analyzers\.correlation|Correlation/i.test(t)));
});
