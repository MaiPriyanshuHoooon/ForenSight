// Display helpers for the Dashboard: Scan Activity summaries and module display names.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
const { fpSummary, fpKindName } = await import("../src/modules/data.js");
const { setModuleNames, moduleLabel } = await import("../src/next/shell/names.js");

test("fpSummary: a spawn reads 'Started <exe>' with the component label; the once-only prefix is dropped", () => {
  const e = { Kind: "CliChild", Detail: "[performed once for this process at 23:49:22.511Z and reused] Device Serial: spawned '/bin/df /Users/p/x/' (pid 11320)" };
  assert.equal(fpSummary(e), "Started df (Device Serial)");
  assert.equal(fpSummary({ Kind: "CliChild", Detail: "Device Serial: spawned '/bin/df /Users/p/x/' (pid 11320) [performed once for this process at 23:49:22.511Z and reused]" }), "Started df (Device Serial)");
  assert.equal(fpSummary({ Kind: "CliChild", Detail: "RAM Acquire: spawned 'C:/Out/acq\\forenram_arm64.exe dump C:/Out/m.raw' (pid 9)" }), "Started forenram_arm64.exe (RAM Acquire)");
});

test("fpSummary: other kinds read the label and the first clause, with paths as file names", () => {
  assert.equal(fpSummary({ Kind: "Network", Detail: "Live/IoC active sweep NOT run \u2014 flag off \u2014 --active-network-sweep was not set." }), "Live/IoC active sweep NOT run");
  assert.equal(fpSummary({ Kind: "Elevation", Detail: "Home directory discovery: privilege = elevated; scope = all resolved user homes." }), "Home directory discovery: privilege = elevated");
  assert.equal(fpSummary({ Kind: "Other", Detail: "Full Disk Access preflight: read-only directory listing of /Users/p/Library/Safari -> Granted." }), "Full Disk Access preflight: read-only directory listing of Safari -> Granted");
});

test("fpSummary: one line that is never cut (the cell wraps)", () => {
  const s = fpSummary({ Kind: "Other", Detail: `Label: ${"word ".repeat(60)}` });
  assert.ok(s.startsWith("Label: word word") && !s.endsWith(" ") && !s.includes("\u2026"), s);
  assert.equal(fpKindName("CliChild"), "Programs Started");
});

test("moduleLabel: module names from app.modules, fixed names for non-module ids, else the id", () => {
  setModuleNames([{ Id: "crossplatform.browser", DisplayName: "Browser Data" }]);
  assert.equal(moduleLabel("crossplatform.browser"), "Browser Data");
  assert.equal(moduleLabel("licensing"), "License Check");
  assert.equal(moduleLabel("report"), "Report");
  assert.equal(moduleLabel("report.thumbnails"), "Report Thumbnails");
  assert.equal(moduleLabel("analyzers.correlation"), "Correlation");
  assert.equal(moduleLabel("some.unknown"), "some.unknown");
});
