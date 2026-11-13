import { fmtN } from "./dom.js";
import {
  Chart,
  BarController,
  BarElement,
  LineController,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  LogarithmicScale,
  RadialLinearScale,
  DoughnutController,
  PolarAreaController,
  ArcElement,
  Tooltip,
  Legend,
  Title,
} from "chart.js";
import { TreemapController, TreemapElement } from "chartjs-chart-treemap";
import { readThemeColors, categoricalSeriesColors, categoricalColorFor, severityPalette } from "./theme.js";
import { FONT_STACK } from "./font.js";

Chart.register(
  BarController,
  BarElement,
  LineController,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  LogarithmicScale,
  RadialLinearScale,
  DoughnutController,
  PolarAreaController,
  ArcElement,
  Tooltip,
  Legend,
  Title,
  TreemapController,
  TreemapElement
);

// Chart.js v4 animates every chart in over ~1s by default, and a view's charts are created the
// first time that view is built — so clicking a module showed its panel, then left the charts
// visibly growing in afterwards, which reads as "still loading" rather than as motion. An evidence
// report is a document to be read, not a dashboard to be watched: the numbers should be on screen
// the instant the view is. It also cuts the work a view switch costs, since an animating chart
// re-renders every frame for the whole duration instead of drawing once.
// Interactivity is untouched — this disables transitions, not tooltips/hover/legend toggling.
Chart.defaults.animation = false;
Chart.defaults.animations.colors = false;
Chart.defaults.animations.x = false;
Chart.defaults.animations.y = false;
Chart.defaults.transitions.active.animation.duration = 0;
Chart.defaults.transitions.resize.animation.duration = 0;

const FONT = FONT_STACK;

// dataviz skill, marks-and-anatomy.md: "Bars → value at the tip." A tiny
// custom plugin instead of pulling in chartjs-plugin-datalabels as a whole
// dependency for one label per bar.
const endValueLabelPlugin = {
  id: "endValueLabel",
  afterDatasetsDraw(chart) {
    const { ctx } = chart;
    const colors = readThemeColors();
    ctx.save();
    ctx.font = `500 11px ${FONT}`;
    ctx.fillStyle = colors.textSecondary;
    ctx.textBaseline = "middle";
    chart.data.datasets.forEach((dataset, di) => {
      const meta = chart.getDatasetMeta(di);
      meta.data.forEach((bar, i) => {
        const value = dataset.data[i];
        if (value == null) return;
        ctx.textAlign = "left";
        ctx.fillText(String(value), bar.x + 6, bar.y);
      });
    });
    ctx.restore();
  },
};

function glassTooltip(colors) {
  return {
    backgroundColor: colors.bgSurface,
    borderColor: colors.glassBorder,
    borderWidth: 1,
    cornerRadius: 8,
    padding: 10,
    titleColor: colors.textPrimary,
    bodyColor: colors.textSecondary,
    titleFont: { family: FONT, size: 12, weight: "600" },
    bodyFont: { family: FONT, size: 12 },
    displayColors: false,
  };
}

function legendConfig(colors, extra = {}) {
  return {
    display: true,
    position: "bottom",
    labels: { color: colors.textSecondary, font: { family: FONT, size: 11 }, boxWidth: 10, boxHeight: 10 },
    ...extra,
  };
}

/** Facts collected per sub-artifact — horizontal bar because sub-artifact
 * names ("Saved Wi-Fi Passwords") run long. UI.md §8 v2.3: sub-artifacts are
 * this chart family's plotted categories (it switches bar↔sunburst↔treemap
 * via the ⋮ menu), so each bar gets its category's color from the shared
 * `colorMap` — falls back to solid cyan when no map is given (a caller that
 * only ever renders the bar structure, e.g. a component-strip "Top N" list).
 *
 * docs/gateways/critical-hits-thumbnails.md §6.2: the top-level Dashboard
 * facts-per-sub-artifact chart's value axis is logarithmic, not linear — a
 * browser sub-artifact routinely produces thousands of rows while most
 * others produce tens/hundreds, and on a linear axis the small bars visually
 * vanish. This is opt-in per call site (`{ log: true }`), NOT this helper's
 * default — `renderFactsBar` is also reused for per-module drill-down charts
 * (§6.2.2: "unaffected by this change") and per-field value-frequency charts
 * (facts-table.js's component strip, e.g. "Chrome 12 / Firefox 3 / Safari 1"
 * — no dynamic-range problem to fix, and a log axis there just makes every
 * singleton value's bar vanish instead). `min: 0.9`, not `1` — Chart.js takes
 * a log scale's bar BASE from `min` itself (`log(1) === min` when `min: 1`),
 * so a real, correctly-counted sub-artifact with exactly 1 fact would draw a
 * zero-height bar — the exact disappearing-bar defect this fix exists to
 * cure. `0.9` sits below every real count (every count plotted is >= 1, a
 * sub-artifact with zero facts is never included) so `log(1) - log(0.9)` is a
 * small but always-visible sliver. The tooltip keeps showing the real linear
 * count (`ctx.parsed.x` — Chart.js still reports the untransformed data value
 * there, only the pixel mapping changes), so only the bar-length encoding is
 * affected, not what's read out. */
export function renderFactsBar(canvas, countsDesc, colorMap, { log = false } = {}) {
  const colors = readThemeColors();
  const labels = countsDesc.map(([label]) => label);
  const values = countsDesc.map(([, count]) => count);
  const barColors = colorMap ? labels.map((label, i) => colorMap.get(label) ?? categoricalColorFor(i)) : colors.accentCyan;
  const xScale = log
    ? {
        type: "logarithmic",
        min: 0.9,
        grid: { color: colors.borderRest, drawTicks: false },
        // Logarithmic scales generate a tick at every integer within each
        // decade (1,2,3...9,10,20,30...), not just round numbers — labeling
        // all of them reads as decimal clutter (Chart.js's own tick values
        // for a small range aren't even whole, e.g. "1.20"/"2.50"). Standard
        // log-axis convention: label only the power-of-10 ticks, leave the
        // rest as unlabeled gridlines.
        ticks: {
          color: colors.textMuted,
          font: { family: FONT, size: 11 },
          // Float `log10` rounding (log10(1000) can land at 2.9999999999996)
          // means an exact-integer check would silently drop real
          // power-of-10 ticks — compare against the nearest integer within
          // a tolerance instead.
          callback: (value) => {
            const log10 = Math.log10(value);
            return Math.abs(log10 - Math.round(log10)) < 1e-9 ? fmtN(Number(value)) : "";
          },
        },
        border: { display: false },
      }
    : {
        beginAtZero: true,
        grid: { color: colors.borderRest, drawTicks: false },
        ticks: { color: colors.textMuted, font: { family: FONT, size: 11 }, precision: 0 },
        border: { display: false },
      };
  return new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [{ data: values, backgroundColor: barColors, borderRadius: 4, maxBarThickness: 16, categoryPercentage: 0.7, barPercentage: 0.9 }],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      layout: { padding: { right: 28 } },
      scales: {
        x: xScale,
        y: { grid: { display: false }, ticks: { color: colors.textSecondary, font: { family: FONT, size: 11 }, autoSkip: false }, border: { display: false } },
      },
      plugins: {
        legend: { display: false },
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.parsed.x} fact(s)` } },
      },
    },
    plugins: [endValueLabelPlugin],
  });
}

/** Facts per sub-artifact, sunburst structure (UI.md §8): a nested multi-ring
 * doughnut — inner ring = module totals, outer ring = each module's
 * sub-artifacts, colored as lighter shades of the parent module's hue so the
 * parent/child relationship reads without a second palette. Chart.js draws
 * dataset[0] as the outer-most ring, so sub-artifacts (leaves) go first.
 *
 * UI.md §8 v2.3 categorical color rule: the outer ring's sub-artifacts are
 * this chart family's real categories (shared with the bar/treemap
 * structures), so they take their color from the shared `colorMap` — a
 * single-module scan (this codebase's most common real scan) previously
 * lightened ONE parent hue across all its leaves, reading as an all-cyan
 * sunburst; that defect is gone once leaves get distinct colors instead of
 * shades of their parent. The inner (module) ring still gets its own
 * distinct color per module so the parent/child grouping stays legible.
 *
 * docs/gateways/critical-hits-thumbnails.md §6.2 decision: NOT log-compressed,
 * unlike the sibling bar/treemap structures. A sunburst's whole point is that
 * the inner (module) ring's angle equals the sum of its own outer-ring
 * (sub-artifact) children's angles — log-transforming only the outer ring
 * would break that nesting invariant (the rings would visibly stop lining up
 * at each module's boundary), and log-transforming both rings independently
 * doesn't preserve sums either (log(a) + log(b) != log(a+b)). The bar and
 * treemap marks are each independent (one bar/cell, no parent-sums-children
 * relationship to preserve), so the same fix doesn't carry over cleanly here. */
export function renderFactsSunburst(canvas, { moduleTotals, subArtifactRows, colorMap }) {
  const colors = readThemeColors();
  const moduleIndex = new Map(moduleTotals.map(([label], i) => [label, i]));

  const outerColors = subArtifactRows.map((row, i) => colorMap?.get(row.subArtifact) ?? categoricalColorFor(i));

  return new Chart(canvas, {
    type: "doughnut",
    data: {
      labels: subArtifactRows.map((r) => r.subArtifact),
      datasets: [
        {
          label: "Sub-artifact",
          data: subArtifactRows.map((r) => r.count),
          backgroundColor: outerColors,
          borderColor: colors.bgSurface,
          borderWidth: 2,
          weight: 3,
        },
        {
          label: "Module",
          data: moduleTotals.map(([, n]) => n),
          backgroundColor: moduleTotals.map(([label]) => categoricalColorFor(moduleIndex.get(label) ?? 0)),
          borderColor: colors.bgSurface,
          borderWidth: 2,
          weight: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "35%",
      plugins: {
        legend: { display: false },
        tooltip: {
          ...glassTooltip(colors),
          callbacks: { label: (ctx) => `${ctx.label}: ${ctx.parsed} fact(s)` },
        },
      },
    },
  });
}

/** Facts per sub-artifact, treemap structure (UI.md §8): vendored
 * chartjs-chart-treemap, two-level tree (module → sub-artifact). UI.md §8
 * v2.3: each sub-artifact cell takes its color from the shared `colorMap` —
 * the same category keeps the same color whether it's showing as a bar, a
 * sunburst leaf, or a treemap cell.
 *
 * docs/gateways/critical-hits-thumbnails.md §6.2: rect area is driven by a
 * log-transformed `weight` field, not the raw `count` — a linear area has the
 * same "thousands vs. tens" legibility problem the bar chart has (a browser
 * sub-artifact's cell would otherwise swallow the whole treemap). `weight` is
 * a display-only field computed here; the real count still drives every
 * label/tooltip via `_data.count` (chartjs-chart-treemap stashes each tree
 * node's original object on `raw._data`), so nothing downstream reads the
 * transformed value as if it were a real count. `+ 1` keeps every weight
 * positive (counts are always >= 1 here, so this never divides toward 0). */
export function renderFactsTreemap(canvas, { rows, moduleOrder, colorMap }) {
  const colors = readThemeColors();
  const moduleIndex = new Map(moduleOrder.map((label, i) => [label, i]));
  const weightedRows = rows.map((r) => ({ ...r, weight: Math.log2(r.count + 1) }));

  return new Chart(canvas, {
    type: "treemap",
    data: {
      datasets: [
        {
          tree: weightedRows,
          key: "weight",
          groups: ["module", "subArtifact"],
          spacing: 1,
          borderWidth: 1,
          borderColor: colors.bgSurface,
          backgroundColor(ctx) {
            const raw = ctx.raw;
            if (!raw) return categoricalColorFor(0);
            const subArtifactLabel = raw._data?.subArtifact;
            if (colorMap?.has(subArtifactLabel)) return colorMap.get(subArtifactLabel);
            const moduleLabel = Array.isArray(raw.g) ? raw.g[0] : raw.g;
            return categoricalColorFor(moduleIndex.get(moduleLabel) ?? 0);
          },
          labels: {
            display: true,
            color: colors.bgBase,
            font: { family: FONT, size: 11, weight: "500" },
            formatter(ctx) {
              return ctx.raw?._data?.subArtifact ?? "";
            },
          },
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          ...glassTooltip(colors),
          callbacks: {
            title: (items) => items[0]?.raw?._data?.subArtifact ?? "",
            // A leaf (sub-artifact) node's `_data` is one `weightedRows` entry
            // and has `.count` directly. A group (module) CAPTION BAND's
            // `_data` is chartjs-chart-treemap's own group-summary object,
            // which has no `.count` field at all — falling back to `?? 0`
            // there used to render a module caption as "0 fact(s)" even
            // though its children plainly aren't empty. `.children` on that
            // summary object IS the array of this module's own leaf rows, so
            // summing their real (untransformed) counts gives the correct
            // module total instead of a fabricated zero.
            label: (ctx) => {
              const data = ctx.raw?._data;
              const count = data?.count ?? data?.children?.reduce((sum, c) => sum + (c.count ?? 0), 0) ?? 0;
              return `${data?.module ?? data?.g ?? ""}: ${count} fact(s)`;
            },
          },
        },
      },
    },
  });
}

const FOOTPRINT_KIND_LABELS = ["CliChild", "Elevation", "TargetMount", "Network", "Other"];

/** Shared doughnut body for any small categorical breakdown (UI.md §8 v2.3:
 * one distinct color per category, cycling the series order then
 * lightened/darkened steps once it repeats). `colorMap`, when given, keeps
 * this in sync with sibling bar/treemap structures of the same data (e.g. a
 * component-strip mini-chart's donut↔bar↔treemap trio) — falls back to
 * plain index-cycling otherwise (e.g. the footprint-by-kind doughnut, whose
 * fixed kind order is already stable across its own doughnut/polar/bar
 * structures without needing a shared map). `unit` only changes the
 * tooltip's trailing noun so a footprint chart reads "entrie(s)" and a
 * fact-field breakdown reads "fact(s)" without duplicating the chart config
 * twice. */
function categoricalDoughnut(canvas, countsInOrder, unit, colorMap) {
  const colors = readThemeColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  const sliceColors = labels.map((label, i) => colorMap?.get(label) ?? categoricalColorFor(i));
  return new Chart(canvas, {
    type: "doughnut",
    data: { labels, datasets: [{ data: values, backgroundColor: sliceColors, borderColor: colors.bgSurface, borderWidth: 2 }] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "55%",
      plugins: {
        legend: legendConfig(colors),
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.label}: ${ctx.parsed} ${unit}(s)` } },
      },
    },
  });
}

/** Footprint entries by kind — a fixed, small set of real identities, so this
 * is categorical: UI.md §8's general series order, one color per kind. */
export function renderFootprintDoughnut(canvas, countsInOrder) {
  return categoricalDoughnut(canvas, countsInOrder, "entrie");
}

/** Same categorical doughnut, for a sub-module component strip's data-driven
 * field breakdown (UI.md §4 v2.2 Level 3 — e.g. connection-state donut). */
export function renderCategoryDonut(canvas, countsInOrder, colorMap) {
  return categoricalDoughnut(canvas, countsInOrder, "fact", colorMap);
}

/** Flat categorical treemap — the component-strip mini-chart's third
 * structure (UI.md §8 v2.3: "component-strip mini-charts get doughnut↔bar↔
 * treemap"), one cell per category (no module grouping, unlike
 * renderFactsTreemap's two-level tree). Colored from the same shared
 * `colorMap` as that strip's donut/bar structures. */
export function renderCategoryTreemap(canvas, countsInOrder, colorMap) {
  const colors = readThemeColors();
  return new Chart(canvas, {
    type: "treemap",
    data: {
      datasets: [
        {
          tree: countsInOrder.map(([label, count]) => ({ label, count })),
          key: "count",
          groups: ["label"],
          spacing: 1,
          borderWidth: 1,
          borderColor: colors.bgSurface,
          backgroundColor(ctx) {
            const label = ctx.raw?._data?.label;
            return colorMap?.get(label) ?? categoricalColorFor(ctx.dataIndex ?? 0);
          },
          labels: {
            display: true,
            color: colors.bgBase,
            font: { family: FONT, size: 11, weight: "500" },
            formatter: (ctx) => ctx.raw?._data?.label ?? "",
          },
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { display: false },
        tooltip: {
          ...glassTooltip(colors),
          callbacks: { label: (ctx) => `${ctx.raw?._data?.label ?? ""}: ${ctx.raw?.v ?? 0} fact(s)` },
        },
      },
    },
  });
}

export function renderFootprintPolar(canvas, countsInOrder) {
  const colors = readThemeColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  // ponytail: FootprintKind is a closed 4-value enum (data.js's
  // FOOTPRINT_KIND_ORDER), so `i` never exceeds the 5-color base palette and
  // categoricalColorFor(i) always returns a plain hex string here — the "+99
  // alpha suffix" trick below only works for hex. If a 6th kind is ever
  // added, switch to a real rgba() helper instead of string-concat alpha.
  const sliceColors = labels.map((_, i) => categoricalColorFor(i));
  return new Chart(canvas, {
    type: "polarArea",
    data: { labels, datasets: [{ data: values, backgroundColor: sliceColors.map((c) => `${c}99`), borderColor: sliceColors }] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        r: {
          grid: { color: colors.borderRest },
          angleLines: { color: colors.borderRest },
          ticks: { color: colors.textMuted, backdropColor: "transparent", font: { family: FONT, size: 10 }, precision: 0 },
          pointLabels: { color: colors.textSecondary, font: { family: FONT, size: 11 } },
        },
      },
      plugins: {
        legend: legendConfig(colors),
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.label}: ${ctx.formattedValue} entrie(s)` } },
      },
    },
  });
}

export function renderFootprintBar(canvas, countsInOrder) {
  const colors = readThemeColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  const barColors = countsInOrder.map((_, i) => categoricalColorFor(i));

  return new Chart(canvas, {
    type: "bar",
    data: { labels, datasets: [{ data: values, backgroundColor: barColors, borderRadius: 4, maxBarThickness: 24, categoryPercentage: 0.6, barPercentage: 0.9 }] },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      layout: { padding: { right: 28 } },
      scales: {
        x: { beginAtZero: true, grid: { color: colors.borderRest, drawTicks: false }, ticks: { color: colors.textMuted, font: { family: FONT, size: 11 }, precision: 0 }, border: { display: false } },
        y: { grid: { display: false }, ticks: { color: colors.textSecondary, font: { family: FONT, size: 11 } }, border: { display: false } },
      },
      plugins: {
        legend: { display: false },
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.parsed.x} entrie(s)` } },
      },
    },
    plugins: [endValueLabelPlugin],
  });
}

/** Footprint log timeline — a swimlane scatter (one lane per Kind, x = minutes
 * elapsed since scan start) built from real per-entry timestamps rather than
 * a bucketed/binned line, since footprint events are sparse discrete
 * occurrences, not a continuous trend. */
export function renderTimelineScatter(canvas, entriesWithElapsed, scanDurationMinutes) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const datasets = FOOTPRINT_KIND_LABELS.map((kind, i) => ({
    label: kind,
    data: entriesWithElapsed.filter((e) => e.Kind === kind).map((e) => ({ x: e.elapsedMinutes, y: i, detail: e.Detail, moduleId: e.ModuleId, ts: e.TimestampUtc })),
    backgroundColor: palette[i % palette.length],
    borderColor: palette[i % palette.length],
    pointRadius: 5,
    pointHoverRadius: 7,
    showLine: false,
  })).filter((ds) => ds.data.length > 0);

  return new Chart(canvas, {
    type: "line",
    data: { datasets },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      layout: { padding: { top: 8, bottom: 4 } },
      scales: {
        x: {
          type: "linear",
          min: 0,
          max: Math.max(scanDurationMinutes, 0.5),
          title: { display: true, text: "Minutes elapsed since scan start", color: colors.textMuted, font: { family: FONT, size: 11 } },
          grid: { color: colors.borderRest },
          ticks: { color: colors.textMuted, font: { family: FONT, size: 10 } },
          border: { display: false },
        },
        y: {
          min: -0.5,
          max: FOOTPRINT_KIND_LABELS.length - 0.5,
          ticks: { stepSize: 1, color: colors.textSecondary, font: { family: FONT, size: 11 }, callback: (value) => FOOTPRINT_KIND_LABELS[value] ?? "" },
          grid: { color: colors.borderRest },
          border: { display: false },
        },
      },
      plugins: {
        legend: legendConfig(colors),
        tooltip: {
          ...glassTooltip(colors),
          callbacks: {
            title: (items) => items[0]?.raw?.ts ?? "",
            label: (ctx) => `${ctx.dataset.label} — ${ctx.raw.moduleId}`,
            afterLabel: (ctx) => ctx.raw.detail ?? "",
          },
        },
      },
    },
  });
}

/** Cumulative footprint entries over elapsed time — the alternate "stepped
 * line" structure for the footprint-timeline pairing (UI.md §8): a running
 * total is a continuous trend, so unlike the scatter default this one IS a
 * line, stepped because the underlying events are discrete jumps not a
 * smooth quantity. */
export function renderTimelineStepped(canvas, cumulativePoints, scanDurationMinutes) {
  const colors = readThemeColors();
  return new Chart(canvas, {
    type: "line",
    data: {
      datasets: [
        {
          label: "Cumulative footprint entries",
          data: cumulativePoints,
          borderColor: colors.accentCyan,
          backgroundColor: `${colors.accentCyan}22`,
          stepped: true,
          fill: true,
          pointRadius: 3,
          pointBackgroundColor: colors.accentCyan,
          borderWidth: 2,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: {
          type: "linear",
          min: 0,
          max: Math.max(scanDurationMinutes, 0.5),
          title: { display: true, text: "Minutes elapsed since scan start", color: colors.textMuted, font: { family: FONT, size: 11 } },
          grid: { color: colors.borderRest },
          ticks: { color: colors.textMuted, font: { family: FONT, size: 10 } },
          border: { display: false },
        },
        y: {
          beginAtZero: true,
          title: { display: true, text: "Cumulative entries", color: colors.textMuted, font: { family: FONT, size: 11 } },
          ticks: { color: colors.textMuted, font: { family: FONT, size: 10 }, precision: 0 },
          grid: { color: colors.borderRest },
          border: { display: false },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.parsed.y} entrie(s) by this point` } },
      },
    },
  });
}

/** Severity mix (Dashboard, new in v2.1) — stacked bar structure. One bar per
 * module, segments = the fixed four severity tiers. Uses the locked §1
 * severity mapping, never the general categorical order. */
export function renderSeverityStackedBar(canvas, { moduleLabels, seriesByTier }) {
  const colors = readThemeColors();
  const tiers = severityPalette();
  return new Chart(canvas, {
    type: "bar",
    data: {
      labels: moduleLabels,
      datasets: tiers.map((t) => ({ label: t.tier, data: seriesByTier[t.tier], backgroundColor: t.color, borderRadius: 3, maxBarThickness: 40 })),
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { stacked: true, grid: { display: false }, ticks: { color: colors.textSecondary, font: { family: FONT, size: 11 } }, border: { display: false } },
        y: { stacked: true, beginAtZero: true, grid: { color: colors.borderRest }, ticks: { color: colors.textMuted, font: { family: FONT, size: 11 }, precision: 0 }, border: { display: false } },
      },
      plugins: {
        legend: legendConfig(colors),
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.dataset.label}: ${ctx.parsed.y}` } },
      },
    },
  });
}

/** Severity mix, doughnut structure — totals across all modules, fixed §1
 * severity colors. */
export function renderSeverityDoughnut(canvas, severityCounts) {
  const colors = readThemeColors();
  const tiers = severityPalette();
  const labels = severityCounts.map(([tier]) => tier);
  const values = severityCounts.map(([, count]) => count);
  const tierColor = new Map(tiers.map((t) => [t.tier, t.color]));
  return new Chart(canvas, {
    type: "doughnut",
    data: { labels, datasets: [{ data: values, backgroundColor: labels.map((l) => tierColor.get(l)), borderColor: colors.bgSurface, borderWidth: 2 }] },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "55%",
      plugins: {
        legend: legendConfig(colors),
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.label}: ${ctx.parsed}` } },
      },
    },
  });
}
