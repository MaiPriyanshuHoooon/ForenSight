// Alternate views registry. A sub-artifact whose name is in a view's `subArtifacts` gets a "Table | <label>" toggle in its header.
//
// TO ADD A VIEW: create alt-views/<id>.js exporting `view`, import it below and add it to VIEWS. That is the whole change.
//
// CONTRACT
//   export const view = { id, label, subArtifacts: [names], appliesTo?(moduleId) -> bool, render(container, ctx) -> dispose? }
//   render() runs when the view is shown and again (after dispose) whenever the global filters change the rows; container is empty and laid out.
//   ctx.rows            facts after the global filters/search/noise rule (newest first, the table's own row set)
//   ctx.subArtifact     the sub-artifact name         ctx.moduleId   its module id
//   ctx.allFacts        every fact in the report (lazy getter; only the module's own facts until all islands have decoded)
//   ctx.truncation      { Carried, Total, PerSource } when the report budget trimmed this sub-artifact, else null (say so on your face, as the table does)
//   ctx.siblings(sub)   facts of another sub-artifact in the same module (always available)
//   ctx.openRecord(f)   opens the table's own full-record detail in the shared drawer beside the view; ctx.onRecordClose(fn) runs when it closes
//   ctx.esc(s)          HTML-escapes a string; prefer el()/textContent from ../dom.js, never innerHTML with a field value
//   ctx.virtualList(container, items, renderItem, opts)   see virtual-list.js
//   Print: .alt-host is hidden and the table prints instead. Style with --color-* tokens, solid fills on scrolling surfaces, no backdrop-filter.
import { el, onDisplayTimezoneChange } from "../dom.js";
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
import { view as deviceShelf } from "./device-shelf.js";
import { view as startupBoard } from "./startup-board.js";
import { view as calendarHeatmap } from "./calendar-heatmap.js";
import { view as hitsInContext } from "./hits-in-context.js";

export const VIEWS = [chat, terminalReplay, browserSessions, personCard, processTree, connectionMap, dayTimeline, fileExplorer, recents, groupRoster, reader, appShelf, deviceShelf, startupBoard, calendarHeatmap, hitsInContext];

export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const choice = new Map(); // session-only memory of the picked view per sub-artifact (view id, absent = table)

/** The one view offered for this sub-artifact in this module: where several claim it, the most specific (fewest sub-artifacts) wins, then registry order. */
export function viewsFor(moduleId, sub) {
  const hits = VIEWS.filter((v) => v.subArtifacts.includes(sub) && (!v.appliesTo || v.appliesTo(moduleId)));
  hits.sort((a, b) => a.subArtifacts.length - b.subArtifacts.length);
  return hits.slice(0, 1);
}

/**
 * Builds the toggle and the host for a sub-artifact, or null when it has no alternate view.
 * @returns {{node: HTMLElement, host: HTMLElement, isAlt: () => boolean, onChange: (fn) => void, setRows: (entries) => void, show: () => void, hide: () => void} | null}
 */
export function createAltSet({ moduleId, subArtifact, siblings, allFacts, renderDetail, truncation = null }) {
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
  const closeRecord = () => { host.classList.remove("alt-open"); dBody.replaceChildren(); for (const fn of closers) fn(); };
  dClose.addEventListener("click", closeRecord);
  host.addEventListener("keydown", (ev) => { if (ev.key === "Escape" && host.classList.contains("alt-open")) closeRecord(); });
  const openRecord = (fact) => { dTitle.textContent = `${fact.SubArtifact ?? "Record"} record`; dBody.replaceChildren(renderDetail(fact)); host.classList.add("alt-open"); };

  let rows = [], facts = [], visible = false, dispose = null, timer = 0;
  function renderActive() {
    dispose?.(); dispose = null;
    body.replaceChildren();
    closers.clear();
    const v = active();
    if (!v || !visible) return;
    const ctx = {
      rows: facts, subArtifact, moduleId, siblings, truncation, openRecord, esc, virtualList,
      get allFacts() { return allFacts(); },
      onRecordClose: (fn) => closers.add(fn),
    };
    const out = v.render(body, ctx);
    dispose = typeof out === "function" ? out : null;
  }
  onDisplayTimezoneChange(() => { if (visible) renderActive(); });

  return {
    node, host, isAlt: () => active() !== null,
    onChange: (fn) => subs.add(fn),
    setRows(entries) {
      const same = rows.length === entries.length && rows[0] === entries[0] && rows[rows.length - 1] === entries[entries.length - 1];
      rows = entries;
      if (same) return;
      facts = entries.map((e) => e.fact);
      if (!visible) return;
      clearTimeout(timer);
      timer = setTimeout(() => visible && renderActive(), 150);
    },
    show() { visible = true; facts = rows.map((e) => e.fact); renderActive(); },
    hide() { visible = false; clearTimeout(timer); dispose?.(); dispose = null; body.replaceChildren(); },
  };
}
