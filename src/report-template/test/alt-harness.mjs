// Shared fixtures for the alternate-view tests: fake DOM, a ctx builder, and synthetic facts (no real data).
import { readFileSync, readdirSync } from "node:fs";
import { installAltDom, FNode } from "./alt-fake-dom.mjs";

installAltDom();
const dir = new URL("../src/modules/alt-views/", import.meta.url);
export const { VIEWS, viewsFor, createAltSet } = await import(new URL("registry.js", dir));
export const { virtualList } = await import(new URL("virtual-list.js", dir));
export { FNode };

export const PAYLOAD = "<img src=x onerror=alert(1)>";
const TIME_KEY = /(_utc|_time|timestamp|_at$|date|^day|^start|first_|last_|visited|created|modified|^when$)/i;

// Every field name any view mentions: quoted strings plus dotted/underscored property names in the sources.
export const FIELD_KEYS = (() => {
  const keys = new Set("body direction deleted starred answered action counterpart ssid name term url title uid shell status host origin groups emails organisation phone image cmdline pid ppid user app type".split(" "));
  for (const f of readdirSync(dir)) {
    if (!f.endsWith(".js")) continue;
    const src = readFileSync(new URL(f, dir), "utf8");
    for (const m of src.matchAll(/"([A-Za-z_][A-Za-z0-9_]{1,40})"/g)) keys.add(m[1]);
    for (const m of src.matchAll(/\.([a-z]+(?:_[a-z0-9]+)+)\b/g)) keys.add(m[1]);
  }
  for (const bad of ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__", "length"]) keys.delete(bad);
  return [...keys];
})();

/** Every string field is the payload, except (when validTimes) time-looking keys, which carry a parseable instant. */
export function payloadFields(validTimes, i = 0) {
  const F = {};
  for (const k of FIELD_KEYS) F[k] = validTimes && TIME_KEY.test(k) ? `2026-01-02T0${3 + (i % 5)}:04:05Z` : PAYLOAD;
  return F;
}
export const payloadFact = (SubArtifact, validTimes, ModuleId = "mobile.ios", i = 0) => ({ ModuleId, SubArtifact, Severity: PAYLOAD, Fields: payloadFields(validTimes, i) });

/** Builds a ctx like registry.js does; renderAll swaps in a virtualList that draws every item (so tripwires see all rows). */
export function makeCtx({ rows, allFacts = rows, moduleId = "mobile.ios", subArtifact = rows[0]?.SubArtifact ?? "x", truncation = null, renderAll = false }) {
  const opened = [], navigated = [];
  const all = renderAll
    ? (c, items, renderItem) => { c.replaceChildren(...items.map(renderItem)); return { scroller: c, setItems(n) { c.replaceChildren(...n.map(renderItem)); }, refresh() {}, scrollToIndex() {}, dispose() {} }; }
    : virtualList;
  const siblings = (s) => allFacts.filter((f) => f.SubArtifact === s);
  const entries = rows.map((fact) => { const t = Date.parse(fact.Fields?.timestamp_utc ?? ""); return { fact, ts: Number.isNaN(t) ? null : t, searchText: Object.values(fact.Fields ?? {}).join(" ").toLowerCase(), longFields: [] }; });
  // family: this sub-artifact's rows, the module's siblings, and the cross-module names from every fact (no filter in the harness)
  const family = (subs, { cross = [] } = {}) => {
    const out = [], from = [];
    for (const sub of subs) {
      if (sub === subArtifact) { out.push(...rows); continue; }
      const src = (cross.includes(sub) ? allFacts.filter((f) => f.SubArtifact === sub) : siblings(sub)).filter((f) => !rows.includes(f));
      out.push(...src);
      if (src.length) from.push({ sub, n: src.length });
    }
    return { rows: out, from, trimmed: [], pending: false };
  };
  return {
    opened, navigated,
    ctx: {
      rows, entries, subArtifact, moduleId, truncation, virtualList: all, family,
      get allFacts() { return allFacts; },
      siblings, trimOf: () => null,
      openRecord: (f) => opened.push(f), navigate: (...a) => navigated.push(a), onRecordClose() {},
    },
  };
}
export const newContainer = () => new FNode("div");
export const viewById = (id) => VIEWS.find((v) => v.id === id);

/** Renders a view and returns { container, dispose, opened }; awaits settle for async views. */
export function renderView(view, opts) {
  const { ctx, opened, navigated } = makeCtx(opts);
  const container = newContainer();
  const dispose = view.render(container, ctx);
  return { container, dispose, opened, navigated, ctx };
}
export const text = (n) => n.textContent;
export function all(node, pred) { const out = []; const w = (n) => n.children.forEach((c) => { if (c.nodeType === 1 && pred(c)) out.push(c); w(c); }); w(node); return out; }
export const byClass = (node, cls) => all(node, (c) => c.classList.contains(cls));
