import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { VIEWS, viewsFor, createAltSet, newContainer, byClass, all } from "./alt-harness.mjs";

test("fifteen views are registered, each with id, label, sub-artifacts and render", () => {
  assert.equal(VIEWS.length, 15);
  assert.equal(new Set(VIEWS.map((v) => v.id)).size, 15);
  for (const v of VIEWS) {
    assert.ok(v.id && v.label, v.id);
    assert.ok(Array.isArray(v.subArtifacts) && v.subArtifacts.length > 0, v.id);
    assert.ok(v.subArtifacts.every((s) => typeof s === "string" && s), v.id);
    assert.equal(typeof v.render, "function", v.id);
    assert.ok(v.appliesTo === undefined || typeof v.appliesTo === "function", v.id);
  }
});

test("every claimed sub-artifact resolves to exactly one view, the most specific claimant", () => {
  const subs = new Set(VIEWS.flatMap((v) => v.subArtifacts));
  for (const s of subs) {
    const got = viewsFor("mobile.ios", s);
    assert.equal(got.length, 1, s);
    const claimants = VIEWS.filter((v) => v.subArtifacts.includes(s) && (!v.appliesTo || v.appliesTo("mobile.ios")));
    assert.equal(got[0].subArtifacts.length, Math.min(...claimants.map((v) => v.subArtifacts.length)), s);
  }
});

test("conflicts: the narrower view wins a shared sub-artifact", () => {
  assert.equal(viewsFor("windows.artifacts", "Logon Events")[0].id, "calendar-heatmap");
  assert.equal(viewsFor("windows.artifacts", "Unusual-Hours Activity")[0].id, "calendar-heatmap");
  assert.equal(viewsFor("windows.artifacts", "Process Execution")[0].id, "day-timeline");
});

test("unknown or missing sub-artifacts have no view and do not throw", () => {
  assert.deepEqual(viewsFor("windows.artifacts", "Nope"), []);
  assert.deepEqual(viewsFor(undefined, undefined), []);
});

test("chat applies only to mobile modules", () => {
  for (const sub of ["WhatsApp Messages", "Messages"]) {
    assert.equal(viewsFor("mobile.android/comms", sub)[0].id, "chat");
    assert.equal(viewsFor("macos.artifacts", sub).length, 0);
    assert.equal(viewsFor("windows.artifacts", sub).length, 0);
    assert.equal(viewsFor(undefined, sub).length, 0);
  }
});

test("createAltSet: null without a view; toggle switches views and show/hide render and clear", () => {
  assert.equal(createAltSet({ moduleId: "x", subArtifact: "Nope", siblings: () => [], allFacts: () => [], renderDetail: () => null }), null);
  const set = createAltSet({ moduleId: "windows.artifacts", subArtifact: "Run Keys", siblings: () => [], allFacts: () => [], renderDetail: () => newContainer() });
  assert.equal(set.isAlt(), false);
  let changed = 0;
  set.onChange(() => changed++);
  const btns = all(set.node, (n) => n.tagName === "BUTTON");
  assert.deepEqual(btns.map((b) => b.dataset.v), ["table", "startup-board"]);
  btns[1].click();
  assert.equal(set.isAlt(), true);
  assert.equal(changed, 1);
  set.setRows([{ fact: { ModuleId: "windows.artifacts", SubArtifact: "Run Keys", Fields: { name: "a" } } }]);
  set.show();
  const body = set.host.children[0];
  assert.ok(byClass(body, "abb-sb").length === 1);
  set.hide();
  assert.equal(body.children.length, 0);
  btns[0].click();
  assert.equal(set.isAlt(), false);
});

test("wiring: facts-table builds the alt set and main.js feeds it moduleId/siblings/allFacts", () => {
  const src = (p) => readFileSync(new URL(`../src/${p}`, import.meta.url), "utf8");
  assert.match(src("modules/facts-table.js"), /createAltSet\(\{[^}]*moduleId[^}]*siblings[^}]*allFacts/);
  const main = src("main.js");
  assert.match(main, /moduleId: mod\.Id/);
  assert.match(main, /siblings: \(name\)/);
  assert.match(main, /allFacts: \(\)/);
});

test("registry shows the trim banner only when the budget trimmed the sub-artifact", () => {
  const mk = (truncation) => createAltSet({ moduleId: "windows.artifacts", subArtifact: "Run Keys", truncation, siblings: () => [], allFacts: () => [], renderDetail: () => newContainer() });
  const render = (set) => { set.node.children.find((n) => n.tagName === "BUTTON" && n.dataset.v === "startup-board")?.click(); set.setRows([]); set.show(); return byClass(set.host, "alt-trim"); };
  const trimmed = render(mk({ Carried: 10, Total: 25 }));
  assert.equal(trimmed.length, 1);
  assert.match(trimmed[0].textContent, /Showing 10 of 25 facts/);
  assert.equal(render(mk({ Carried: 25, Total: 25 })).length, 0);
  assert.equal(render(mk(null)).length, 0);
});
