import { el } from "./dom.js";

/** UI.md §8 v2.2 — OpenCTI-style widget grid vocabulary. Every widget card is
 * headed by a small 12px UPPERCASE muted label (kebab.js's chartCard uses the
 * same header treatment for chart widgets; this file covers the non-chart
 * widget shapes: stat tiles and ranked lists). Shared between dashboard.js
 * (Level 1 + Level 2 dashboards) and facts-table.js (Level 3 component
 * strip) so the two don't drift into separate stat-tile markup. */

export function widgetCard(title, body) {
  return el("div", { class: "glass-card p-4 flex flex-col" }, [
    el("h3", { class: "text-[12px] uppercase tracking-[0.5px] font-medium text-text-muted mb-3" }, title),
    body,
  ]);
}

/** Big-number stat tile (28-32px per UI.md §8). Non-interactive. */
export function statTile(label, value, accentClass = "text-text-primary") {
  return el("div", { class: "glass-card hover-glow ambient-glow p-4 flex flex-col gap-1" }, [
    el("span", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted" }, label),
    el("span", { class: `text-[32px] leading-none font-semibold ${accentClass}` }, String(value)),
  ]);
}

/** Clickable stat tile — Module Dashboard's "one stat tile per sub-artifact,
 * clickable through to its view" (UI.md §4 v2.2 Level 2). */
export function statTileLink(label, value, href, accentClass = "text-text-primary") {
  return el("a", { href, class: "glass-card hover-glow ambient-glow p-4 flex flex-col gap-1 block" }, [
    el("span", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted truncate" }, label),
    el("span", { class: `text-[28px] leading-none font-semibold ${accentClass}` }, String(value)),
  ]);
}

/** Ranked list widget (UI.md §8: "rows of label + count, top-N") — a
 * distinct widget shape from a bar chart: compact rows with an inline mini
 * bar for relative scale, no axis/legend/canvas. */
export function rankedList(entriesDesc) {
  if (entriesDesc.length === 0) return el("p", { class: "text-[12px] text-text-muted" }, "No data.");
  const max = Math.max(...entriesDesc.map(([, n]) => n), 1);
  return el(
    "div",
    { class: "space-y-2" },
    entriesDesc.map(([label, count], i) =>
      el("div", { class: "flex items-center gap-3" }, [
        el("span", { class: "mono text-[11px] text-text-muted w-4 shrink-0" }, String(i + 1)),
        el("span", { class: "text-[13px] text-text-secondary truncate flex-1 min-w-0" }, label),
        el("div", { class: "h-1.5 rounded-full bg-bg-tertiary w-16 shrink-0 overflow-hidden" }, [
          el("div", { class: "h-full bg-accent-cyan rounded-full", style: `width:${Math.round((count / max) * 100)}%` }),
        ]),
        el("span", { class: "mono text-[12px] text-text-primary w-8 text-right shrink-0" }, String(count)),
      ])
    )
  );
}
