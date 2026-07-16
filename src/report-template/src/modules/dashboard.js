import { el, slug } from "./dom.js";
import { chartCard, emptyChartCard } from "./kebab.js";
import { statTile, statTileLink, widgetCard, rankedList } from "./widgets.js";
import { countFactsBySubArtifact, factsByModuleTotal, factsBySubArtifactGrouped, severityMixCounts, severityMixByModule } from "./data.js";
import { renderFactsBar, renderFactsSunburst, renderFactsTreemap, renderSeverityStackedBar, renderSeverityDoughnut } from "./charts.js";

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
  const factsChartHeight = Math.min(420, Math.max(240, factsCounts.length * 24));

  const factsCard =
    factsCounts.length === 0
      ? emptyChartCard("Facts collected per sub-artifact", "No facts collected this scan.")
      : chartCard({
          title: "Facts collected per sub-artifact",
          heightPx: factsChartHeight,
          structures: [
            { id: "bar", label: "Bar" },
            { id: "sunburst", label: "Sunburst" },
            { id: "treemap", label: "Treemap" },
          ],
          render: (id, canvas) => {
            if (id === "sunburst") return renderFactsSunburst(canvas, { moduleTotals, subArtifactRows });
            if (id === "treemap") return renderFactsTreemap(canvas, { rows: subArtifactRows, moduleOrder: moduleTotals.map(([label]) => label) });
            return renderFactsBar(canvas, factsCounts);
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

/** Module dashboard (Level 2, UI.md §4/§8 v2.2): clicking a parent module
 * navigates here — a widget grid aggregating ALL of that module's
 * sub-artifacts. One clickable stat tile per sub-artifact (name + big count,
 * linking through to its Level-3 view), the same locked facts
 * bar/sunburst/treemap switcher as the global dashboard but scoped to this
 * module's own sub-artifacts, a classification breakdown (severity-mix
 * stacked-bar/doughnut switcher, same scope), and a data-driven "most active
 * sub-artifacts" ranked-list widget. Everything here is derived from the
 * module's real facts — nothing invented. */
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

  const factsCounts = [...subArtifacts.entries()].map(([sub, facts]) => [sub, facts.length]).sort((a, b) => b[1] - a[1]);
  const factsChartHeight = Math.min(420, Math.max(200, factsCounts.length * 28));
  const subArtifactRows = factsCounts.map(([subArtifact, count]) => ({ module: module.DisplayName, subArtifact, count }));
  const moduleTotals = [[module.DisplayName, allFacts.length]];

  const factsCard = chartCard({
    title: "Facts per sub-artifact",
    heightPx: factsChartHeight,
    structures: [
      { id: "bar", label: "Bar" },
      { id: "sunburst", label: "Sunburst" },
      { id: "treemap", label: "Treemap" },
    ],
    render: (id, canvas) => {
      if (id === "sunburst") return renderFactsSunburst(canvas, { moduleTotals, subArtifactRows });
      if (id === "treemap") return renderFactsTreemap(canvas, { rows: subArtifactRows, moduleOrder: moduleTotals.map(([label]) => label) });
      return renderFactsBar(canvas, factsCounts);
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

  const topList = widgetCard("Most active sub-artifacts", rankedList(factsCounts.slice(0, 5)));

  container.appendChild(el("div", { class: "grid grid-cols-1 lg:grid-cols-3 gap-4 mt-5" }, [factsCard.el, severityCard.el, topList]));

  factsCard.mount();
  severityCard.mount();
}
