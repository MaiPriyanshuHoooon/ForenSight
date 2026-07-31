import { el, slug } from "./dom.js";
import { chartCard, emptyChartCard } from "./kebab.js";
import { statTile, statTileLink, widgetCard, rankedList } from "./widgets.js";
import { countFactsBySubArtifact, factsByModuleTotal, factsBySubArtifactGrouped, severityMixCounts, severityMixByModule } from "./data.js";
import { renderFactsBar, renderFactsSunburst, renderFactsTreemap, renderSeverityStackedBar, renderSeverityDoughnut } from "./charts.js";
import { categoricalColorMap } from "./theme.js";

/** Dashboard view (Planning.md §12.2 / UI.md §4 v2.1): leads with KPIs +
 * summary charts only. All meta-prose (disclosure, footprint log, elevation
 * notes) lives in the Scan Integrity view instead — see scan-integrity.js. */
export function renderDashboard(container, { modules, factsByModule, facts, totalFacts, subArtifactCount, footprintCount, elevationCount }) {
  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Dashboard"));
  container.appendChild(
    el(
      "p",
      { class: "text-[13px] text-text-secondary mb-5" },
      "Scan summary — facts collected and severity mix. See Scan Integrity for the footprint log and honest-disclosure statement."
    )
  );

  container.appendChild(
    el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" }, [
      statTile("Facts collected", totalFacts),
      statTile("Sub-artifacts covered", subArtifactCount),
      statTile("Footprint entries logged", footprintCount, footprintCount > 0 ? "text-warning-amber" : "text-text-primary"),
      statTile("Elevation uses", elevationCount, elevationCount > 0 ? "text-warning-amber" : "text-success-emerald"),
    ])
  );

  const factsCounts = countFactsBySubArtifact(facts);
  const moduleTotals = factsByModuleTotal(facts, modules);
  const subArtifactRows = factsBySubArtifactGrouped(facts, modules, factsByModule);
  // chartCard has no per-structure height (one canvas height serves whichever
  // structure is active), so this is sized off the DEFAULT structure's row
  // count — module-level, now that "By module" is the default and what the
  // print canvas always uses (see the structures array below). Sizing off
  // the busier sub-artifact list instead would render the actual default
  // view in an oversized, mostly-empty card.
  const factsChartHeight = Math.min(420, Math.max(240, moduleTotals.length * 24));
  // UI.md §8 v2.3 categorical color rule: one label -> color map, built from
  // the module-grouped (canonical) order, shared by all three structures so
  // a sub-artifact's color never changes when the ⋮ menu switches structure.
  const factsColorMap = categoricalColorMap(subArtifactRows.map((r) => r.subArtifact));

  // docs/gateways/critical-hits-thumbnails.md §6.2: an explicit "one bar per
  // MODULE" aggregate, reachable alongside bar/sunburst/treemap via the same
  // ⋮ switcher — never Top-N/"Other" capping (every module stays visible
  // either way). Module-level bar is the DEFAULT structure (user directive,
  // 2026-07-31 — the coarser module-level view is the right at-a-glance
  // default; sub-artifact-level bar/sunburst/treemap stay one click away via
  // the same switcher, never removed). The card's own heading tracks whichever
  // structure is active — "per module" vs. "per sub-artifact" — rather than
  // a fixed label that goes wrong the moment the default flips.
  const moduleCountsDesc = [...moduleTotals].sort((a, b) => b[1] - a[1]);
  const moduleColorMap = categoricalColorMap(moduleCountsDesc.map(([label]) => label));
  const factsCardTitle = (structureId) => (structureId === "module-bar" ? "Facts collected per module" : "Facts collected per sub-artifact");

  const factsCard =
    factsCounts.length === 0
      ? emptyChartCard("Facts collected", "No facts collected this scan.")
      : chartCard({
          title: factsCardTitle,
          heightPx: factsChartHeight,
          structures: [
            { id: "module-bar", label: "By module" },
            { id: "bar", label: "By sub-artifact" },
            { id: "sunburst", label: "Sunburst" },
            { id: "treemap", label: "Treemap" },
          ],
          render: (id, canvas) => {
            if (id === "sunburst") return renderFactsSunburst(canvas, { moduleTotals, subArtifactRows, colorMap: factsColorMap });
            if (id === "treemap") return renderFactsTreemap(canvas, { rows: subArtifactRows, moduleOrder: moduleTotals.map(([label]) => label), colorMap: factsColorMap });
            if (id === "bar") return renderFactsBar(canvas, factsCounts, factsColorMap, { log: true });
            return renderFactsBar(canvas, moduleCountsDesc, moduleColorMap, { log: true });
          },
        });

  const severityCounts = severityMixCounts(facts);
  const severityByModule = severityMixByModule(facts, modules);
  const severityCard =
    totalFacts === 0
      ? emptyChartCard("Severity mix", "No facts collected this scan — nothing to score yet.")
      : chartCard({
          title: "Severity mix",
          heightPx: 240,
          structures: [
            { id: "stacked-bar", label: "Stacked bar" },
            { id: "doughnut", label: "Doughnut" },
          ],
          render: (id, canvas) => (id === "doughnut" ? renderSeverityDoughnut(canvas, severityCounts) : renderSeverityStackedBar(canvas, severityByModule)),
        });

  container.appendChild(el("div", { class: "grid grid-cols-1 lg:grid-cols-2 gap-4 mt-5" }, [factsCard.el ?? factsCard, severityCard.el ?? severityCard]));

  // Chart.js needs the canvas laid out with real dimensions before drawing —
  // mount only after the cards are attached to the DOM.
  factsCard.mount?.();
  severityCard.mount?.();
}

/** A module's summary chart grid (UI.md §4/§8 v2.2): the same locked facts
 * bar/sunburst/treemap switcher, a classification breakdown (severity-mix
 * stacked-bar/doughnut switcher), and a data-driven "most active
 * sub-artifacts" ranked-list widget, all scoped to one module's own
 * sub-artifacts. Extracted from renderModuleDashboard so it can be reused
 * as-is by the Level 1b Modules overview (v2.3), which stacks every module's
 * summary charts below the module tile grid — same widget-grid structure,
 * never sub-module raw tables. */
function renderModuleSummaryCharts(container, { module, subArtifacts }) {
  const allFacts = [...subArtifacts.values()].flat();
  const factsCounts = [...subArtifacts.entries()].map(([sub, facts]) => [sub, facts.length]).sort((a, b) => b[1] - a[1]);
  const factsChartHeight = Math.min(420, Math.max(200, factsCounts.length * 28));
  const subArtifactRows = factsCounts.map(([subArtifact, count]) => ({ module: module.DisplayName, subArtifact, count }));
  const moduleTotals = [[module.DisplayName, allFacts.length]];
  // Canonical color order is the sub-artifacts' own (registry/collector)
  // insertion order — NOT `subArtifactRows`, which is sorted by count for
  // the bar chart's display ranking. The global Dashboard's facts chart
  // (renderDashboard, above) also derives its colorMap from insertion order
  // via factsBySubArtifactGrouped, so a sub-artifact keeps the same color
  // whether it's showing in the global Dashboard, the Modules overview, or
  // this module's own dashboard — not just across one chart's ⋮ structures.
  const factsColorMap = categoricalColorMap([...subArtifacts.keys()]);

  const factsCard = chartCard({
    title: "Facts per sub-artifact",
    heightPx: factsChartHeight,
    structures: [
      { id: "bar", label: "Bar" },
      { id: "sunburst", label: "Sunburst" },
      { id: "treemap", label: "Treemap" },
    ],
    render: (id, canvas) => {
      if (id === "sunburst") return renderFactsSunburst(canvas, { moduleTotals, subArtifactRows, colorMap: factsColorMap });
      if (id === "treemap") return renderFactsTreemap(canvas, { rows: subArtifactRows, moduleOrder: moduleTotals.map(([label]) => label), colorMap: factsColorMap });
      return renderFactsBar(canvas, factsCounts, factsColorMap);
    },
  });

  const severityByModule = severityMixByModule(allFacts, [module]);
  const severityCounts = severityMixCounts(allFacts);
  const severityCard = chartCard({
    title: "Classification breakdown",
    heightPx: 240,
    structures: [
      { id: "stacked-bar", label: "Stacked bar" },
      { id: "doughnut", label: "Doughnut" },
    ],
    render: (id, canvas) => (id === "doughnut" ? renderSeverityDoughnut(canvas, severityCounts) : renderSeverityStackedBar(canvas, severityByModule)),
  });

  const topList = widgetCard("Most active sub-artifacts", rankedList(factsCounts.slice(0, 5), factsColorMap));

  container.appendChild(el("div", { class: "grid grid-cols-1 lg:grid-cols-3 gap-4 mt-5" }, [factsCard.el, severityCard.el, topList]));

  factsCard.mount();
  severityCard.mount();
}

export { renderModuleSummaryCharts };

/** Module dashboard (Level 2, UI.md §4/§8 v2.2): clicking a parent module
 * navigates here — a widget grid aggregating ALL of that module's
 * sub-artifacts. One clickable stat tile per sub-artifact (name + big count,
 * linking through to its Level-3 view) followed by the module's summary
 * chart grid (renderModuleSummaryCharts, above). Everything here is derived
 * from the module's real facts — nothing invented. */
export function renderModuleDashboard(container, { module, subArtifacts }) {
  const moduleSlug = slug(module.Id);
  const allFacts = [...subArtifacts.values()].flat();

  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, module.DisplayName));
  container.appendChild(
    el(
      "p",
      { class: "text-[13px] text-text-secondary mb-5" },
      `Module dashboard — ${subArtifacts.size} sub-artifact(s), ${allFacts.length} fact(s) collected. Select a tile below for its full data view.`
    )
  );

  container.appendChild(
    el(
      "div",
      { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" },
      [...subArtifacts.entries()].map(([sub, facts]) => statTileLink(sub, facts.length, `#sub-${moduleSlug}-${slug(sub)}`))
    )
  );

  renderModuleSummaryCharts(container, { module, subArtifacts });
}
