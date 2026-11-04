import { el, slug, fmtDuration } from "./dom.js";
import { chartCard, emptyChartCard } from "./kebab.js";
import { statTile, statTileLink, widgetCard, rankedList } from "./widgets.js";
import { severityMixCounts } from "./data.js";
import { renderFactsBar, renderFactsSunburst, renderFactsTreemap, renderSeverityStackedBar, renderSeverityDoughnut, renderCategoryDonut } from "./charts.js";
import { categoricalColorMap } from "./theme.js";
import { isPhoneReport, deviceCard } from "./phone.js";

function scanStatHeader(meta) {
  const elapsedMs = new Date(meta.ScanEndUtc).getTime() - new Date(meta.ScanStartUtc).getTime();
  const items = typeof meta.ItemsProcessed === "number" ? meta.ItemsProcessed : null;
  const hits = typeof meta.Hits === "number" ? meta.Hits : null;
  const rate = items != null && Number.isFinite(elapsedMs) && elapsedMs >= 1000 ? Math.round(items / (elapsedMs / 1000)) : null;

  return el("div", { class: "mb-5" }, [
    el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" }, [
      statTile("Items processed", items ?? "—"),
      // Hits read as a finding, not a warning — high-rose, the same red the High severity tier uses
      // everywhere else and the same one the scan screen shows, so the number does not change colour
      // between the app and the exhibit. Critical red stays reserved for the Critical tier alone.
      statTile("Hits flagged", hits ?? "—", hits > 0 ? "text-high-rose" : "text-text-primary"),
      statTile("Elapsed", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)),
      statTile("Items per second", rate ?? "—"),
    ]),
    el(
      "p",
      { class: "text-[12px] text-text-muted leading-relaxed mt-3" },
      "Real measured counts from this run, not estimates. “Items processed” is the tool's own live " +
        "telemetry counter — the artifact records and matched files each module actually examined and " +
        "emitted, incremented as the work happened. It is deliberately NOT a count of every filesystem " +
        "path enumerated: ForenSight does not measure a separate enumerated-path total, so no such figure " +
        "is stated anywhere in this report. “Elapsed” is wall-clock time from scan start to scan end, and " +
        "“items per second” is that counter divided by it — shown only where the run lasted at least one " +
        "second, since a shorter run cannot support a meaningful rate."
    ),
  ]);
}

/** Dashboard view (Planning.md §12.2 / UI.md §4 v2.1): leads with KPIs +
 * summary charts only. All meta-prose (disclosure, footprint log, elevation
 * notes) lives in the Scan Integrity view instead — see scan-integrity.js. */
export function renderDashboard(container, { scanMetadata, summary, footprintCount, elevationCount, onHero }) {
  // Every number here comes from the shell island's precomputed per-sub-artifact counts
  // (data.js's summarizeIndex), never from walking facts — that is what lets the Dashboard paint
  // before any module's facts island has been decoded.
  const { totalFacts, totalCollected, subArtifactCount, factsCounts, moduleTotals, subArtifactRows, severityCounts, severityByModule } = summary;
  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Dashboard"));
  container.appendChild(
    el(
      "p",
      { class: "text-[13px] text-text-secondary mb-5" },
      "Scan summary — facts collected and severity mix. See Scan Integrity for the footprint log and honest-disclosure statement."
    )
  );

  // A computer scan leads with the triage verdict hero; main.js fills the host once the correlation records are decoded.
  if (onHero) {
    const hero = el("div", { id: "verdict-hero", class: "mb-5" });
    container.appendChild(hero);
    onHero(hero);
  }
  // A phone report leads with the device card: what was examined, and how (Gateways #26/#27).
  if (isPhoneReport(scanMetadata)) container.appendChild(deviceCard(scanMetadata));
  container.appendChild(scanStatHeader(scanMetadata ?? {}));

  // Lead with what the scan COLLECTED (facts.json's complete, untrimmed count), not what this HTML
  // exhibit carries after Gateway #19's per-sub-artifact volume budget — a report that says "51,270
  // facts" when the scan actually found 345,803 understates itself by 6x. The exhibit figure is
  // still stated, just as the secondary line, never silently dropped.
  container.appendChild(
    el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" }, [
      statTile(
        "Facts collected",
        totalCollected.toLocaleString(),
        "text-text-primary",
        totalCollected !== totalFacts ? `${totalFacts.toLocaleString()} in this exhibit` : null
      ),
      statTile("Sub-artifacts covered", subArtifactCount),
      statTile("Footprint entries logged", footprintCount, footprintCount > 0 ? "text-warning-amber" : "text-text-primary"),
      statTile("Elevation uses", elevationCount, elevationCount > 0 ? "text-warning-amber" : "text-success-emerald"),
    ])
  );

  // UI.md §8 v2.3 categorical color rule: one label -> color map, built from
  // the module-grouped (canonical) order, shared by every structure so a
  // sub-artifact's color never changes when the ⋮ menu switches structure.
  const factsColorMap = categoricalColorMap(subArtifactRows.map((r) => r.subArtifact));

  // The module and sub-artifact views are now two SEPARATE cards rather than
  // two structures behind one ⋮ switcher. The sub-artifact breakdown routinely
  // carries several times as many rows as the module one, so sharing a
  // half-width card meant the coarse view was oversized and the detailed view
  // was cramped — and one of the two was always hidden. Modules stay in the
  // top row beside the severity mix (the at-a-glance pair); sub-artifacts get
  // a full-width card of their own below, sized to its real row count.
  const moduleCountsDesc = [...moduleTotals].sort((a, b) => b[1] - a[1]);
  const moduleColorMap = categoricalColorMap(moduleCountsDesc.map(([label]) => label));
  const moduleChartHeight = Math.min(420, Math.max(240, moduleTotals.length * 24));

  const factsCard =
    moduleCountsDesc.length === 0
      ? emptyChartCard("Facts collected per module", "No facts collected this scan.")
      : chartCard({
          title: "Facts collected per module",
          heightPx: moduleChartHeight,
          structures: [
            { id: "module-bar", label: "Bar" },
            { id: "module-donut", label: "Donut" },
          ],
          render: (id, canvas) => {
            if (id === "module-donut") return renderCategoryDonut(canvas, moduleCountsDesc, moduleColorMap);
            return renderFactsBar(canvas, moduleCountsDesc, moduleColorMap, { log: true });
          },
        });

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

  // Full-width sub-artifact card, spanning the same width as the two cards
  // above it combined. Height tracks the actual sub-artifact count (this is
  // the busy chart — a scan routinely produces dozens of sub-artifacts), with
  // a higher ceiling than the module card since it now has the whole row.
  const subArtifactChartHeight = Math.min(680, Math.max(280, factsCounts.length * 24));
  const subArtifactCard =
    factsCounts.length === 0
      ? emptyChartCard("Facts collected per sub-artifact", "No facts collected this scan.")
      : chartCard({
          title: "Facts collected per sub-artifact",
          heightPx: subArtifactChartHeight,
          structures: [
            { id: "bar", label: "Bar" },
            { id: "sunburst", label: "Sunburst" },
            { id: "treemap", label: "Treemap" },
          ],
          render: (id, canvas) => {
            if (id === "sunburst") return renderFactsSunburst(canvas, { moduleTotals, subArtifactRows, colorMap: factsColorMap });
            if (id === "treemap") return renderFactsTreemap(canvas, { rows: subArtifactRows, moduleOrder: moduleTotals.map(([label]) => label), colorMap: factsColorMap });
            return renderFactsBar(canvas, factsCounts, factsColorMap, { log: true });
          },
        });

  container.appendChild(el("div", { class: "mt-4" }, [subArtifactCard.el ?? subArtifactCard]));

  // Chart.js needs the canvas laid out with real dimensions before drawing —
  // mount only after the cards are attached to the DOM.
  factsCard.mount?.();
  severityCard.mount?.();
  subArtifactCard.mount?.();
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
  // via the shell island's own module-grouped order, so a sub-artifact keeps the same color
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

  // Tallied from the grouped lists, not by fact.ModuleId: the document split files facts under a module other than their own.
  const severityCounts = severityMixCounts(allFacts);
  const severityByModule = allFacts.length === 0 ? { moduleLabels: [], seriesByTier: { Low: [], Medium: [], High: [], Critical: [] } }
    : { moduleLabels: [module.DisplayName], seriesByTier: Object.fromEntries(severityCounts.map(([tier, n]) => [tier, [n]])) };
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
  // An incomplete, failed or not-run module says so first, as a warning — never as a clean run.
  if (module.IncompleteReason)
    container.appendChild(
      el("div", { class: "glass-card p-4 mb-5 border border-warning-amber/50 bg-warning-amber/10" }, [
        el("p", { class: "text-[12px] uppercase tracking-[0.5px] font-medium text-warning-amber mb-1" }, module.NotRun ? "Not run" : "Incomplete"),
        el("p", { class: "text-[13px] text-text-primary" }, module.IncompleteReason),
      ])
    );
  if (allFacts.length === 0) {
    if (!module.IncompleteReason)
      container.appendChild(el("p", { class: "text-[13px] text-text-secondary mb-5" }, "No facts from this module are in this report. An empty result and a broken collector look the same — see Scan Integrity → footprint log for what it read, and anything removed as system noise."));
    return;
  }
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
