import { el, slug } from "./dom.js";
import { moduleTile } from "./widgets.js";
import { renderModuleSummaryCharts } from "./dashboard.js";

/** Modules overview (Level 1b, UI.md §4 v2.3, NEW): a grid of module tiles
 * (name + fact count + sub-artifact count, clickable through to each
 * module's own Level-2 dashboard), then — scrolling down — every module's
 * summary chart grid stacked below, using the exact same widget-grid
 * structure as the Dashboard and per-module dashboards
 * (renderModuleSummaryCharts, shared with dashboard.js's Level-2 view).
 * Summary charts only, per the spec — never sub-module raw fact tables.
 *
 * Print interpretation call (UI.md §7 print-all-views + this view's own
 * "must also appear in print output sensibly, avoid double-printing"):
 * the per-module chart sections below the tile grid render the SAME chart
 * cards that each module's own Level-2 dashboard view already prints in
 * full (buildViews in main.js prints every view in DOM order). Printing
 * them twice would duplicate every chart in the exhibit for no benefit, so
 * only the tile grid — a compact module index — prints for this view; the
 * chart detail is left to each module dashboard's own print section
 * (`.no-print` on the chart-sections wrapper below, on-screen only). */
export function renderModulesOverview(container, { modules, factsByModule }) {
  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Modules"));
  container.appendChild(
    el(
      "p",
      { class: "text-[13px] text-text-secondary mb-5" },
      "Every module run this scan — fact and sub-artifact counts. Select a tile for its full dashboard, or scroll down for each module's summary charts."
    )
  );

  const present = modules.filter((mod) => factsByModule.get(mod.Id));
  if (present.length === 0) {
    container.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "No modules produced any facts this scan."));
    return;
  }

  const tiles = present.map((mod) => {
    const subArtifacts = factsByModule.get(mod.Id);
    const factCount = [...subArtifacts.values()].reduce((n, list) => n + list.length, 0);
    return moduleTile(mod.DisplayName, factCount, subArtifacts.size, `#module-${slug(mod.Id)}`);
  });
  container.appendChild(el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4 mb-8" }, tiles));

  // Attached BEFORE the charts are built, not after. A chart card resolves the view it belongs to
  // by walking up from its own canvas (view-lifecycle.js), so a card mounted while still detached
  // finds no view, never learns when this one is left, and keeps its Chart.js instance and canvas
  // backing store alive for the rest of the session. This view alone carries a chart pair per
  // module, so it was the single biggest offender.
  const chartSections = el("div", { class: "no-print" });
  container.appendChild(chartSections);
  present.forEach((mod) => {
    const subArtifacts = factsByModule.get(mod.Id);
    const section = el("div", { class: "mb-8" });
    chartSections.appendChild(section);
    section.appendChild(el("h2", { class: "text-[16px] font-semibold text-text-primary mb-1" }, mod.DisplayName));
    renderModuleSummaryCharts(section, { module: mod, subArtifacts });
  });
}
