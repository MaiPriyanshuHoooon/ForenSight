// Gateway #18 follow-on: the topbar's optional "Case" chain-of-custody span
// must render first (before Host/Scan) when ScanMetadata.CaseNumber is
// present, and must not render at all (no "Case: —" clutter) when it's
// null/absent. Uses the minimal dom-stub (no jsdom/browser — see
// dom-stub.mjs's doc comment) so this runs under plain `node --test`.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub, findAll } from "./dom-stub.mjs";

installDomStub();
const { renderTopbar } = await import("../src/modules/topbar.js");

function render(scanMetadata) {
  const container = document.createElement("div");
  renderTopbar(container, { scanMetadata, payload: {}, facts: [] });
  return container;
}

test("CaseNumber present renders a 'Case' label first, before Host", () => {
  const container = render({ HostOs: "Windows", ScanStartUtc: "2026-01-01T00:00:00Z", CaseNumber: "TEST-2026-001" });
  const metaRow = findAll(container, "div").find((d) => d.className.includes("hidden md:flex"));
  const topLevelSpans = metaRow.children; // the three (or two) `<span class="flex items-baseline...">` rows
  const rowLabels = topLevelSpans.map((row) => row.children[0].children[0].textContent);
  assert.deepEqual(rowLabels, ["Case", "Host", "Scan"]);
  const caseValue = topLevelSpans[0].children[1].children[0].textContent;
  assert.equal(caseValue, "TEST-2026-001");
});

test("CaseNumber absent renders no 'Case' span at all", () => {
  const container = render({ HostOs: "Windows", ScanStartUtc: "2026-01-01T00:00:00Z" });
  const metaRow = findAll(container, "div").find((d) => d.className.includes("hidden md:flex"));
  const rowLabels = metaRow.children.map((row) => row.children[0].children[0].textContent);
  assert.deepEqual(rowLabels, ["Host", "Scan"]);
});

test("CaseNumber empty string is falsy — treated the same as absent", () => {
  const container = render({ HostOs: "Windows", ScanStartUtc: "2026-01-01T00:00:00Z", CaseNumber: "" });
  const metaRow = findAll(container, "div").find((d) => d.className.includes("hidden md:flex"));
  const rowLabels = metaRow.children.map((row) => row.children[0].children[0].textContent);
  assert.deepEqual(rowLabels, ["Host", "Scan"]);
});
