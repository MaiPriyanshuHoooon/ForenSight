import { el } from "./dom.js";
import { categoricalColorFor, themedStyle } from "./theme.js";

/** UI.md §8 v2.2 — OpenCTI-style widget grid vocabulary. Every widget card is
 * headed by a small 12px UPPERCASE muted label (kebab.js's chartCard uses the
 * same header treatment for chart widgets; this file covers the non-chart
 * widget shapes: stat tiles and ranked lists). Shared between dashboard.js
 * (Level 1 + Level 2 dashboards), modules-overview.js (Level 1b), and
 * facts-table.js (Level 3 component strip) so they don't drift into separate
 * stat-tile markup.
 *
 * v2.3: every widget/card carries the §5 glow (ambient rest glow + hover
 * glow), not just "key surfaces" — `hover-glow ambient-glow` is on every
 * card-producing helper in this file now, not just statTile(Link). */

export function widgetCard(title, body, extraClass = "") {
  return el("div", { class: `glass-card hover-glow ambient-glow p-4 flex flex-col ${extraClass}` }, [
    el("h3", { class: "text-[12px] uppercase tracking-[0.5px] font-medium text-text-muted mb-3" }, title),
    body,
  ]);
}

/** Big-number stat tile (28-32px per UI.md §8). Non-interactive. `sub`, when given, is a small
 * secondary line under the number — e.g. leading with the true collected total while stating the
 * (smaller) exhibit figure underneath, rather than silently reporting the subset as the whole. */
export function statTile(label, value, accentClass = "text-text-primary", sub = null) {
  return el("div", { class: "glass-card hover-glow ambient-glow p-4 flex flex-col gap-1" }, [
    el("span", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted" }, label),
    el("span", { class: `text-[32px] leading-none font-semibold ${accentClass}` }, String(value)),
    sub ? el("span", { class: "text-[11px] text-text-muted" }, sub) : null,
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

/** Module tile — Modules overview's "name + fact count + sub-artifact count,
 * clickable through to the module dashboard" (UI.md §4 Level 1b, v2.3). */
export function moduleTile(name, factCount, subArtifactCount, href, incompleteReason, notRun) {
  return el("a", { href, class: "glass-card hover-glow ambient-glow p-4 flex flex-col gap-3 block", title: incompleteReason ?? null }, [
    el("span", { class: "text-[13px] font-medium text-text-primary truncate" }, name),
    el("div", { class: "flex items-baseline gap-5" }, [
      el("div", { class: "flex flex-col gap-0.5" }, [
        el("span", { class: "text-[24px] leading-none font-semibold text-accent-cyan" }, String(factCount)),
        el("span", { class: "text-[10px] uppercase tracking-[0.5px] text-text-muted" }, "facts"),
      ]),
      el("div", { class: "flex flex-col gap-0.5" }, [
        el("span", { class: "text-[24px] leading-none font-semibold text-text-primary" }, String(subArtifactCount)),
        el("span", { class: "text-[10px] uppercase tracking-[0.5px] text-text-muted" }, "sub-artifacts"),
      ]),
    ]),
    // Full reason on hover; the tile itself only flags it.
    incompleteReason
      ? el("span", { class: "text-[10px] uppercase tracking-[0.5px] font-medium text-warning-amber" }, notRun ? "Not run — see module" : "Incomplete — see module")
      : factCount === 0
        ? el("span", { class: "text-[10px] uppercase tracking-[0.5px] text-text-muted" }, "No facts")
        : null,
  ]);
}

/** Ranked list widget (UI.md §8: "rows of label + count, top-N") — a
 * distinct widget shape from a bar chart: compact rows with an inline mini
 * bar for relative scale, no axis/legend/canvas. UI.md §8 v2.3 categorical
 * color rule applies here too ("bar-list rows" is named explicitly): each
 * row's mini bar gets its category's color from the shared `colorMap` when
 * the caller has one (keeping it in sync with a sibling chart plotting the
 * same categories), falling back to plain index-cycling otherwise. */
export function rankedList(entriesDesc, colorMap) {
  if (entriesDesc.length === 0) return el("p", { class: "text-[12px] text-text-muted" }, "No data.");
  const max = Math.max(...entriesDesc.map(([, n]) => n), 1);
  return el(
    "div",
    { class: "space-y-2" },
    entriesDesc.map(([label, count], i) => {
      const fill = el("div", { class: "h-full rounded-full", style: `width:${Math.round((count / max) * 100)}%` });
      themedStyle(fill, "background", () => colorMap?.get(label) ?? categoricalColorFor(i));
      return el("div", { class: "flex items-center gap-3" }, [
        el("span", { class: "mono text-[11px] text-text-muted w-4 shrink-0" }, String(i + 1)),
        el("span", { class: "text-[13px] text-text-secondary truncate flex-1 min-w-0" }, label),
        el("div", { class: "h-1.5 rounded-full bg-bg-tertiary w-16 shrink-0 overflow-hidden" }, [
          fill,
        ]),
        el("span", { class: "mono text-[12px] text-text-primary w-8 text-right shrink-0" }, String(count)),
      ]);
    })
  );
}
