// Alternate views registry. A sub-artifact whose name is in a view's `subArtifacts` gets a "Table | <label>" toggle in its header.
//
// TO ADD A VIEW: create alt-views/<id>.js exporting `view`, import it below and add it to VIEWS. That is the whole change.
//
// CONTRACT
//   export const view = { id, label, subArtifacts: [names], appliesTo?(moduleId) -> bool, render(container, ctx) -> dispose? }
//   render() runs when the view is shown and again (after dispose) whenever the global filters change the rows; container is empty and laid out.
//   The registry shows the "Showing X of Y" trim banner above every view and disposes every ctx.virtualList a view creates.
//   ctx.rows            facts after the global filters/search/noise rule (newest first, the table's own row set)
//   ctx.entries         the table's own row entries { fact, ts, searchText, longFields } behind ctx.rows (same order); reuse them, do not re-parse
//   ctx.subArtifact     the sub-artifact name         ctx.moduleId   its module id
//   ctx.family(subs, { cross? })  rows of the listed sub-artifacts as { rows, from, trimmed, pending }:
//                       the current sub-artifact contributes ctx.rows; the others are the SAME module's rows with the table's search/date/noise filter applied;
//                       names in `cross` come from every module (analyzer findings) once all islands are decoded (pending = true and a re-render until then).
//                       from = [{ sub, n }] rows pulled from other sub-artifacts, trimmed = [{ sub, carried, total }]; show both (util.famChips), never present a pending join as zero.
//   ctx.navigate(sub, viewId, state)   jumps to a sub-artifact of this module and switches it to a view (undefined = table); ctx.takeState() returns that one-shot state once
//   ctx.siblings(sub)   UNFILTERED facts of another sub-artifact in the same module, for lookups and counts only (never listed as rows)
//   ctx.trimOf(sub, moduleId?)  { Carried, Total } when that sub-artifact (this module, or the given report module) was itself trimmed by the report budget, else null
//   ctx.allFacts        every fact in the report (lazy getter; only the module's own facts until all islands have decoded); lookups only
//   ctx.truncation      { Carried, Total, PerSource } when the report budget trimmed this sub-artifact, else null (the banner already says so)
//   ctx.openRecord(f)   opens the table's own full-record detail in the shared drawer beside the view; ctx.onRecordClose(fn) runs when it closes
//   ctx.virtualList(container, items, renderItem, opts)   see virtual-list.js
//   Build DOM with el()/textContent from ../dom.js, never innerHTML with a field value. Print: .alt-host is hidden and the table prints instead.
//   Style with --color-* tokens, solid fills on scrolling surfaces, no backdrop-filter. Severity colours are for analyzer severity only.
import { el, onDisplayTimezoneChange, slug, fmtN } from "../dom.js";
import { actTimes } from "./util.js";
import { virtualList } from "./virtual-list.js";
import { view as chat } from "./chat.js";
import { view as terminalReplay } from "./terminal-replay.js";
import { view as browserSessions } from "./browser-sessions.js";
import { view as personCard } from "./person-card.js";
import { view as processTree } from "./process-tree.js";
import { view as connectionMap } from "./connection-map.js";
import { view as dayTimeline } from "./day-timeline.js";
import { view as fileExplorer } from "./file-explorer.js";
import { view as recents } from "./recents.js";
import { view as groupRoster } from "./group-roster.js";
import { view as reader } from "./reader.js";
import { view as appShelf } from "./app-shelf.js";
import { view as startupBoard } from "./startup-board.js";
import { view as calendarHeatmap } from "./calendar-heatmap.js";
import { view as hitsInContext } from "./hits-in-context.js";

export const VIEWS = [chat, terminalReplay, browserSessions, personCard, processTree, connectionMap, dayTimeline, fileExplorer, recents, groupRoster, reader, appShelf, startupBoard, calendarHeatmap, hitsInContext];

const choice = new Map(); // session-only memory of the picked view per sub-artifact (view id, absent = table)
const sets = new Map(); // key -> { refresh } of every built toggle, so navigate() can flip one that already exists
const openHosts = new Set(); // states { host, drawer, close, opens } of every alt set whose record drawer is open
let downSnap = []; // [state, opens] captured at pointerdown, so a click that opened another record is not read as "outside"
const shown = (host) => !host.closest(".view-hidden, .alt-off"); // only the visible section answers Esc
// ONE pair of document listeners for every alt set (clicking a row leaves focus on body, so a host listener never hears Esc).
export const docHandlers = {
  keydown: (ev) => { if (ev.key === "Escape") for (const st of [...openHosts]) if (shown(st.host)) st.close(); },
  pointerdown: () => { downSnap = [...openHosts].map((st) => [st, st.opens]); },
  click: (ev) => { for (const [st, n] of downSnap) if (openHosts.has(st) && st.opens === n && !st.drawer.contains(ev.target)) st.close(); downSnap = []; },
};
if (typeof document !== "undefined") {
  document.addEventListener("keydown", docHandlers.keydown);
  document.addEventListener("pointerdown", docHandlers.pointerdown, true);
  document.addEventListener("click", docHandlers.click);
}
const pending = new Map(); // key -> one-shot state handed to the view the next time it renders

/** Jumps to a sub-artifact, switches it to a view (undefined = table) and hands that view a one-shot state (the chat takes { peer }). */
export function navigate(moduleId, sub, viewId, state) {
  const key = `${moduleId}|${sub}`;
  if (viewId) choice.set(key, viewId); else choice.delete(key);
  if (state !== undefined) pending.set(key, state); else pending.delete(key);
  sets.get(key)?.refresh();
  location.hash = `#sub-${slug(moduleId)}-${slug(sub)}`;
}

/** The one view offered for this sub-artifact in this module: where several claim it, the most specific (fewest sub-artifacts) wins, then registry order. */
export function viewsFor(moduleId, sub) {
  const hits = VIEWS.filter((v) => v.subArtifacts.includes(sub) && (!v.appliesTo || v.appliesTo(moduleId)));
  hits.sort((a, b) => a.subArtifacts.length - b.subArtifacts.length);
  return hits.slice(0, 1);
}

/**
 * Builds the toggle and the host for a sub-artifact, or null when it has no alternate view.
 * @returns {{node: HTMLElement, host: HTMLElement, isAlt: () => boolean, onChange: (fn) => void, setRows: (entries, filter?) => void, show: () => void, hide: () => void} | null}
 */
export function createAltSet({ moduleId, subArtifact, siblings, allFacts, whenAll = () => true, truncationOf = () => null, renderDetail, truncation = null }) {
  const views = viewsFor(moduleId, subArtifact);
  if (views.length === 0) return null;
  const key = `${moduleId}|${subArtifact}`;
  const active = () => views.find((v) => v.id === choice.get(key)) ?? null;
  const subs = new Set();

  // toggle
  const btns = [["table", "Table"], ...views.map((v) => [v.id, v.label])].map(([id, text]) => el("button", { type: "button", "aria-pressed": "false", dataset: { v: id } }, text));
  const paint = () => btns.forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.v === (active()?.id ?? "table"))));
  for (const b of btns) b.addEventListener("click", () => {
    const id = b.dataset.v === "table" ? undefined : b.dataset.v;
    if (id === active()?.id) return;
    if (id) choice.set(key, id); else choice.delete(key);
    paint();
    for (const fn of subs) fn();
  });
  paint();
  const node = el("div", { class: "alt-seg no-print", role: "group", "aria-label": "View" }, btns);

  // host: the view's container beside the shared record drawer
  const body = el("div", { class: "alt-body" });
  const dTitle = el("b", {}, "Record");
  const dClose = el("button", { type: "button", class: "alt-x", "aria-label": "Close record" }, "×");
  const dBody = el("div", { class: "alt-dbody" });
  const drawer = el("aside", { class: "alt-drawer", "aria-label": "Record detail" }, [el("div", { class: "alt-dhead" }, [dTitle, dClose]), dBody]);
  const host = el("div", { class: "alt-host alt-off" }, [body, drawer]);
  const closers = new Set();
  const st = { host, drawer, opens: 0, close: null };
  const closeRecord = () => { openHosts.delete(st); host.classList.remove("alt-open"); dBody.replaceChildren(); for (const fn of closers) fn(); };
  st.close = closeRecord;
  dClose.addEventListener("click", closeRecord);
  const openRecord = (fact) => { st.opens++; openHosts.add(st); dTitle.textContent = `${fact.SubArtifact ?? "Record"} record`; dBody.replaceChildren(renderDetail(fact)); host.classList.add("alt-open"); };

  const tr = truncation && truncation.Total > truncation.Carried ? truncation : null;
  const banner = () => el("div", { class: "alt-trim", role: "note" }, [
    el("strong", {}, `Showing ${fmtN(tr.Carried)} of ${fmtN(tr.Total)} facts. `),
    `The remaining ${fmtN((tr.Total - tr.Carried))} are in facts.json beside this file; the table view carries the same trimmed set.`,
  ]);

  let entries = [], facts = [], flt = { q: "", from: null, to: null, noise: false }, visible = false, dispose = null, timer = 0, loading = false;
  let handles = [];
  const texts = new WeakMap();
  // The table's own search/date/noise filter, applied to a sibling fact (dated by its act time; undated facts fail an active date filter, as in the table).
  const pass = (f) => {
    if (!flt.noise && !flt.q && f.Fields?.noise_class) return false;
    if (flt.q) {
      let t = texts.get(f);
      if (t == null) texts.set(f, (t = `${f.SubArtifact} ${Object.values(f.Fields ?? {}).join(" ")}`.toLowerCase()));
      if (!t.includes(flt.q)) return false;
    }
    if (flt.from != null || flt.to != null) return actTimes(f).some((t) => (flt.from == null || t >= flt.from) && (flt.to == null || t <= flt.to));
    return true;
  };
  const trimmedOf = (sub, modId) => { const t = truncationOf(modId, sub); return t && t.Total > t.Carried ? { sub, carried: t.Carried, total: t.Total } : null; };
  function family(list, { cross = [] } = {}) {
    const rows = [], from = [], trimmed = [];
    let pending = false;
    for (const sub of list) {
      if (sub === subArtifact) { for (const f of facts) rows.push(f); continue; }
      let src;
      if (cross.includes(sub)) {
        const w = whenAll();
        if (w !== true) {
          pending = true;
          if (!loading) { loading = true; Promise.resolve(w).then(() => { loading = false; if (visible) renderActive(); }, () => { loading = false; }); }
          continue;
        }
        src = allFacts().filter((f) => f.SubArtifact === sub);
      } else src = siblings(sub);
      const kept = src.filter(pass);
      for (const f of kept) rows.push(f);
      if (kept.length) from.push({ sub, n: kept.length });
      const t = trimmedOf(sub, src[0]?.ModuleId ?? moduleId);
      if (t) trimmed.push(t);
    }
    return { rows, from, trimmed, pending };
  }

  function stop() { dispose?.(); dispose = null; for (const h of handles) h.dispose(); handles = []; body.replaceChildren(); closers.clear(); }
  function renderActive() {
    stop();
    const v = active();
    if (!v || !visible) return;
    const stage = el("div", { class: "alt-stage" });
    body.append(...(tr ? [banner()] : []), stage);
    const ctx = {
      rows: facts, entries, subArtifact, moduleId, siblings, truncation: tr, openRecord, family,
      navigate: (sub, viewId, state, modId = moduleId) => navigate(modId, sub, viewId, state),
      takeState: () => { const s = pending.get(key); pending.delete(key); return s; },
      trimOf: (sub, modId = moduleId) => { const t = truncationOf(modId, sub); return t && t.Total > t.Carried ? t : null; },
      virtualList: (...a) => { const h = virtualList(...a); handles.push(h); return h; },
      get allFacts() { return allFacts(); },
      onRecordClose: (fn) => closers.add(fn),
    };
    const out = v.render(stage, ctx);
    dispose = typeof out === "function" ? out : null;
  }
  onDisplayTimezoneChange(() => { if (visible) renderActive(); });
  sets.set(key, { refresh: () => { paint(); for (const fn of subs) fn(); } });

  return {
    node, host, isAlt: () => active() !== null,
    onChange: (fn) => subs.add(fn),
    // A new array from the table means the filters changed (applyFilters builds one each pass); the view re-renders on identity, not on a length/first/last guess.
    setRows(next, filter) {
      if (filter) flt = filter;
      if (next === entries) return;
      entries = next;
      facts = next.map((e) => e.fact);
      if (!visible) return;
      clearTimeout(timer);
      timer = setTimeout(() => visible && renderActive(), 150);
    },
    show() { visible = true; facts = entries.map((e) => e.fact); renderActive(); },
    hide() { visible = false; clearTimeout(timer); stop(); },
  };
}
