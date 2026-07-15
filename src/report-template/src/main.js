import "./style.css";
import { el, clear } from "./modules/dom.js";
import { readInjectedData, groupFacts, resolveModules, countFactsBySubArtifact, countFootprintByKind, footprintElapsedMinutes } from "./modules/data.js";
import { renderSidebar } from "./modules/sidebar.js";
import { renderHeader, renderKpiRow } from "./modules/summary.js";
import { renderFactsExplorer } from "./modules/facts-table.js";
import { renderFootprintLog, renderFootprintDisclosure } from "./modules/footprint.js";
import { renderFactsPerSubArtifactChart, renderFootprintByKindChart, renderFootprintTimelineChart } from "./modules/charts.js";

function chartCard(title, canvasId, heightPx = 224) {
  return el("div", { class: "glass-card p-4 flex flex-col" }, [
    el("h3", { class: "text-[13px] font-medium text-text-primary mb-3" }, title),
    el("div", { class: "relative", style: `height:${heightPx}px` }, [el("canvas", { id: canvasId })]),
  ]);
}

function renderTemplatePreviewState(root) {
  clear(root);
  const swatch = (label, cls) => el("div", { class: "flex items-center gap-2" }, [el("span", { class: `w-3 h-3 rounded-full ${cls}` }), el("span", { class: "text-[11px] text-text-secondary" }, label)]);

  root.appendChild(
    el("div", { class: "min-h-screen flex items-center justify-center p-6" }, [
      el("div", { class: "glass-card max-w-xl w-full p-8 space-y-5" }, [
        el("div", { class: "flex items-center gap-3" }, [
          el("span", { class: "w-2.5 h-2.5 rounded-full bg-warning-amber" }),
          el("h1", { class: "text-[18px] font-semibold text-text-primary" }, "Template preview — no data injected"),
        ]),
        el(
          "p",
          { class: "text-[13px] text-text-secondary leading-relaxed" },
          "This is the raw ForenSight report build. The forensight-data script tag still contains its " +
            "un-injected placeholder (or no valid JSON), so there is no scan to render. When core-backend " +
            "generates a real report it replaces that placeholder with the scan payload described in " +
            "docs/report-data-contract.md, and this screen is replaced by the full report."
        ),
        el("div", { class: "grid grid-cols-2 gap-3 pt-2" }, [
          swatch("Low / informational", "bg-low-slate"),
          swatch("Medium", "bg-warning-amber"),
          swatch("High", "bg-high-rose"),
          swatch("Critical / CSAM", "bg-critical-red"),
        ]),
        el("div", { class: "pt-3 border-t border-border-rest space-y-1" }, [
          el("p", { class: "font-sans text-[15px] text-text-primary" }, "Inter — the quick brown fox jumps over 0123456789"),
          el("p", { class: "mono text-[13px] text-text-secondary" }, "JetBrains Mono — SHA256 a3f9…c02e · 192.168.1.1 · 0O1lI"),
        ]),
      ]),
    ])
  );
}

function renderReport(root, payload) {
  clear(root);
  const facts = Array.isArray(payload.Facts) ? payload.Facts : [];
  const footprintEntries = Array.isArray(payload.FootprintEntries) ? payload.FootprintEntries : [];
  const scanMetadata = payload.ScanMetadata ?? {};

  const factsByModule = groupFacts(facts);
  const modules = resolveModules(scanMetadata, factsByModule);
  const subArtifactCount = [...factsByModule.values()].reduce((n, m) => n + m.size, 0);
  const elevationCount = footprintEntries.filter((e) => e.Kind === "Elevation").length;

  // Computed up front (not after the DOM is built) so the facts-per-sub-artifact
  // chart card can size itself to the real category count — a fixed height with
  // a growing category list is what caused Chart.js to smash bars together
  // (see charts.js's maxBarThickness note).
  const factsCounts = countFactsBySubArtifact(facts);
  const factsChartHeight = Math.min(560, Math.max(224, factsCounts.length * 26));
  const footprintCounts = countFootprintByKind(footprintEntries);

  const skipLink = el("a", { href: "#main", class: "skip-link" }, "Skip to report content");
  const sidebar = el("aside", { id: "sidebar", class: "glass-card fixed left-0 top-0 h-screen w-64 flex flex-col z-40 rounded-none border-r border-glass-border no-print" });
  const main = el("main", { id: "main", tabindex: "-1", class: "ml-64 min-h-screen p-6 lg:p-8 space-y-8 max-w-[1400px]" });

  main.appendChild(el("div", { id: "report-header" }));
  main.appendChild(
    el("section", { "aria-labelledby": "overview-heading", class: "space-y-4" }, [
      el("h2", { id: "overview-heading", class: "sr-only" }, "Scan overview"),
      el("div", { id: "report-kpis" }),
      el("div", { class: "grid grid-cols-1 lg:grid-cols-2 gap-4" }, [
        chartCard("Facts collected per sub-artifact", "chart-facts", factsChartHeight),
        chartCard("Footprint entries by kind", "chart-footprint-kind"),
      ]),
      chartCard("Footprint timeline (elapsed minutes since scan start)", "chart-timeline"),
    ])
  );
  main.appendChild(el("section", { id: "report-facts" }));
  main.appendChild(el("section", { id: "report-footprint" }));
  main.appendChild(el("section", { id: "report-disclosure" }));
  main.appendChild(
    el("footer", { class: "text-[11px] text-text-muted pt-4 border-t border-border-rest" }, "ForenSight — static offline report. Generated on-scene; contains no external references.")
  );

  root.appendChild(skipLink);
  root.appendChild(sidebar);
  root.appendChild(main);

  renderSidebar(sidebar, { modules, factsByModule });
  renderHeader(document.getElementById("report-header"), scanMetadata);
  renderKpiRow(document.getElementById("report-kpis"), {
    totalFacts: facts.length,
    subArtifactCount,
    footprintCount: footprintEntries.length,
    elevationCount,
  });
  renderFactsExplorer(document.getElementById("report-facts"), { modules, factsByModule });
  renderFootprintLog(document.getElementById("report-footprint"), footprintEntries);
  renderFootprintDisclosure(document.getElementById("report-disclosure"), footprintEntries.length);

  // Charts drawn last, once their canvases exist in the DOM. An empty dataset
  // renders a plain "nothing collected" message instead of a blank/confusing
  // axis (Web Interface Guidelines: handle empty states, don't render broken UI).
  renderOrEmpty(document.getElementById("chart-facts"), factsCounts.length, "No facts collected this scan.", () =>
    renderFactsPerSubArtifactChart(document.getElementById("chart-facts"), factsCounts)
  );
  renderOrEmpty(document.getElementById("chart-footprint-kind"), footprintCounts.filter(([, n]) => n > 0).length, "No footprint entries this scan.", () =>
    renderFootprintByKindChart(document.getElementById("chart-footprint-kind"), footprintCounts)
  );

  const startUtc = scanMetadata.ScanStartUtc ?? footprintEntries[0]?.TimestampUtc;
  const endUtc = scanMetadata.ScanEndUtc ?? footprintEntries.at(-1)?.TimestampUtc ?? startUtc;
  const durationMinutes = startUtc && endUtc ? Math.max((new Date(endUtc) - new Date(startUtc)) / 60000, 0.5) : 1;
  const elapsedEntries = footprintElapsedMinutes(footprintEntries, startUtc);
  renderOrEmpty(document.getElementById("chart-timeline"), footprintEntries.length, "No footprint entries to plot.", () =>
    renderFootprintTimelineChart(document.getElementById("chart-timeline"), elapsedEntries, durationMinutes)
  );
}

function renderOrEmpty(canvas, count, emptyMessage, draw) {
  if (count > 0) {
    draw();
    return;
  }
  const container = canvas.parentElement;
  container.replaceChildren(el("p", { class: "flex items-center justify-center h-full text-[12px] text-text-muted" }, emptyMessage));
}

function boot() {
  const root = document.getElementById("app");
  const payload = readInjectedData();
  if (!payload) {
    renderTemplatePreviewState(root);
    return;
  }
  renderReport(root, payload);
}

document.addEventListener("DOMContentLoaded", boot);
