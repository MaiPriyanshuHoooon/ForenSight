import {
  Chart,
  BarController,
  BarElement,
  LineController,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  RadialLinearScale,
  DoughnutController,
  PolarAreaController,
  ArcElement,
  Tooltip,
  Legend,
  Title,
} from "chart.js";
import { TreemapController, TreemapElement } from "chartjs-chart-treemap";
import { readThemeColors, categoricalSeriesColors, severityPalette } from "./theme.js";

Chart.register(
  BarController,
  BarElement,
  LineController,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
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

const FONT = "IBM Plex Sans";

// dataviz skill, marks-and-anatomy.md: "Bars → value at the tip." A tiny
// custom plugin instead of pulling in chartjs-plugin-datalabels as a whole
// dependency for one label per bar.
const endValueLabelPlugin = {
  id: "endValueLabel",
  afterDatasetsDraw(chart) {
    const { ctx } = chart;
    const colors = readThemeColors();
    ctx.save();
    ctx.font = `500 11px ${FONT}, sans-serif`;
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
    backgroundColor: "rgba(30, 41, 59, 0.92)",
    borderColor: colors.accentCyan,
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

/** Mixes a hex color toward white by `amount` (0 = unchanged, 1 = white) —
 * used so a sunburst's outer-ring (sub-artifact) segments read as a lighter
 * shade of their parent module's inner-ring hue, without a second palette. */
function lightenHex(hex, amount) {
  const n = hex.replace("#", "");
  const r = parseInt(n.slice(0, 2), 16);
  const g = parseInt(n.slice(2, 4), 16);
  const b = parseInt(n.slice(4, 6), 16);
  const mix = (c) => Math.round(c + (255 - c) * amount);
  return `rgb(${mix(r)}, ${mix(g)}, ${mix(b)})`;
}

/** Facts collected per sub-artifact — a magnitude comparison across many
 * categories, so per dataviz's form heuristic this is a single-hue sequential
 * bar chart (not categorical: the bars aren't "identities" to tell apart by
 * color, they're one measure sorted high→low), horizontal because
 * sub-artifact names ("Saved Wi-Fi Passwords") run long. Single series →
 * no legend box needed (the card title already says what's plotted). */
export function renderFactsBar(canvas, countsDesc) {
  const colors = readThemeColors();
  const labels = countsDesc.map(([label]) => label);
  const values = countsDesc.map(([, count]) => count);
  return new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [{ data: values, backgroundColor: colors.accentCyan, borderRadius: 4, maxBarThickness: 16, categoryPercentage: 0.7, barPercentage: 0.9 }],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      layout: { padding: { right: 28 } },
      scales: {
        x: { beginAtZero: true, grid: { color: colors.borderRest, drawTicks: false }, ticks: { color: colors.textMuted, font: { family: FONT, size: 11 }, precision: 0 }, border: { display: false } },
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
 * dataset[0] as the outer-most ring, so sub-artifacts (leaves) go first. */
export function renderFactsSunburst(canvas, { moduleTotals, subArtifactRows }) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const moduleIndex = new Map(moduleTotals.map(([label], i) => [label, i]));
  const moduleCounts = new Map();
  for (const row of subArtifactRows) moduleCounts.set(row.module, (moduleCounts.get(row.module) ?? 0) + 1);
  const seenPerModule = new Map();

  const outerColors = subArtifactRows.map((row) => {
    const idx = moduleIndex.get(row.module) ?? 0;
    const seen = seenPerModule.get(row.module) ?? 0;
    seenPerModule.set(row.module, seen + 1);
    const siblingCount = moduleCounts.get(row.module) ?? 1;
    // Spread lightness across siblings so adjacent leaves of the same parent
    // stay visually distinguishable (0.15 - 0.55 mix-to-white range).
    const amount = siblingCount > 1 ? 0.15 + (0.4 * seen) / (siblingCount - 1) : 0.3;
    return lightenHex(palette[idx % palette.length], amount);
  });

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
          backgroundColor: moduleTotals.map(([label]) => palette[moduleIndex.get(label) % palette.length]),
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
 * chartjs-chart-treemap, two-level tree (module → sub-artifact), rect area =
 * fact count, colored by parent module like the sunburst. */
export function renderFactsTreemap(canvas, { rows, moduleOrder }) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const moduleIndex = new Map(moduleOrder.map((label, i) => [label, i]));

  return new Chart(canvas, {
    type: "treemap",
    data: {
      datasets: [
        {
          tree: rows,
          key: "count",
          groups: ["module", "subArtifact"],
          spacing: 1,
          borderWidth: 1,
          borderColor: colors.bgSurface,
          backgroundColor(ctx) {
            const raw = ctx.raw;
            if (!raw) return categoricalSeriesColors()[0];
            const moduleLabel = Array.isArray(raw.g) ? raw.g[0] : raw.g;
            const idx = moduleIndex.get(moduleLabel) ?? 0;
            return palette[idx % palette.length];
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
            label: (ctx) => `${ctx.raw?._data?.module ?? ""}: ${ctx.raw?.v ?? 0} fact(s)`,
          },
        },
      },
    },
  });
}

const FOOTPRINT_KIND_LABELS = ["CliChild", "Elevation", "Network", "Other"];

/** Shared doughnut body for any small categorical breakdown (fixed set of
 * real identities → UI.md §8's general series order, one color per
 * category). `unit` only changes the tooltip's trailing noun so a footprint
 * chart reads "entrie(s)" and a fact-field breakdown reads "fact(s)" without
 * duplicating the chart config twice. */
function categoricalDoughnut(canvas, countsInOrder, unit) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  return new Chart(canvas, {
    type: "doughnut",
    data: { labels, datasets: [{ data: values, backgroundColor: labels.map((_, i) => palette[i % palette.length]), borderColor: colors.bgSurface, borderWidth: 2 }] },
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
export function renderCategoryDonut(canvas, countsInOrder) {
  return categoricalDoughnut(canvas, countsInOrder, "fact");
}

export function renderFootprintPolar(canvas, countsInOrder) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  return new Chart(canvas, {
    type: "polarArea",
    data: { labels, datasets: [{ data: values, backgroundColor: labels.map((_, i) => `${palette[i % palette.length]}99`), borderColor: labels.map((_, i) => palette[i % palette.length]) }] },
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
  const palette = categoricalSeriesColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  const barColors = countsInOrder.map((_, i) => palette[i % palette.length]);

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
