import {
  Chart,
  BarController,
  BarElement,
  LineController,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  Tooltip,
  Legend,
  Title,
} from "chart.js";
import { readThemeColors, categoricalSeriesColors } from "./theme.js";

Chart.register(
  BarController,
  BarElement,
  LineController,
  LineElement,
  PointElement,
  CategoryScale,
  LinearScale,
  Tooltip,
  Legend,
  Title
);

// dataviz skill, marks-and-anatomy.md: "Bars → value at the tip." A tiny
// custom plugin instead of pulling in chartjs-plugin-datalabels as a whole
// dependency for one label per bar.
const endValueLabelPlugin = {
  id: "endValueLabel",
  afterDatasetsDraw(chart) {
    const { ctx } = chart;
    const colors = readThemeColors();
    ctx.save();
    ctx.font = "500 11px Inter, sans-serif";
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
    titleFont: { family: "Inter", size: 12, weight: "600" },
    bodyFont: { family: "Inter", size: 12 },
    displayColors: false,
  };
}

/** Facts collected per sub-artifact — a magnitude comparison across many
 * categories, so per dataviz's form heuristic this is a single-hue sequential
 * bar chart (not categorical: the bars aren't "identities" to tell apart by
 * color, they're one measure sorted high→low), horizontal because
 * sub-artifact names ("Saved Wi-Fi Passwords") run long. Single series →
 * no legend box needed (the card title already says what's plotted). */
export function renderFactsPerSubArtifactChart(canvas, countsDesc) {
  const colors = readThemeColors();
  const labels = countsDesc.map(([label]) => label);
  const values = countsDesc.map(([, count]) => count);
  return new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [
        {
          data: values,
          backgroundColor: colors.accentCyan,
          borderRadius: 4,
          maxBarThickness: 16,
          categoryPercentage: 0.7,
          barPercentage: 0.9,
        },
      ],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      layout: { padding: { right: 28 } },
      scales: {
        x: {
          beginAtZero: true,
          grid: { color: colors.borderRest, drawTicks: false },
          ticks: { color: colors.textMuted, font: { family: "Inter", size: 11 }, precision: 0 },
          border: { display: false },
        },
        y: {
          grid: { display: false },
          ticks: { color: colors.textSecondary, font: { family: "Inter", size: 11 }, autoSkip: false },
          border: { display: false },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.parsed.x} fact(s)` } },
      },
    },
    plugins: [endValueLabelPlugin],
  });
}

/** Footprint entries by kind — a fixed, small set of real identities
 * (CliChild/Elevation/Network/Other), so this is categorical: UI.md §8's
 * general series order, one color per kind. Returns the label→color pairs so
 * the caller can render an accessible HTML legend (never color-alone
 * identity, dataviz skill §6). */
export function renderFootprintByKindChart(canvas, countsInOrder) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const labels = countsInOrder.map(([label]) => label);
  const values = countsInOrder.map(([, count]) => count);
  const barColors = countsInOrder.map((_, i) => palette[i % palette.length]);

  new Chart(canvas, {
    type: "bar",
    data: { labels, datasets: [{ data: values, backgroundColor: barColors, borderRadius: 4, maxBarThickness: 24, categoryPercentage: 0.6, barPercentage: 0.9 }] },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      layout: { padding: { right: 28 } },
      scales: {
        x: {
          beginAtZero: true,
          grid: { color: colors.borderRest, drawTicks: false },
          ticks: { color: colors.textMuted, font: { family: "Inter", size: 11 }, precision: 0 },
          border: { display: false },
        },
        y: {
          grid: { display: false },
          ticks: { color: colors.textSecondary, font: { family: "Inter", size: 11 } },
          border: { display: false },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: { ...glassTooltip(colors), callbacks: { label: (ctx) => `${ctx.parsed.x} entrie(s)` } },
      },
    },
    plugins: [endValueLabelPlugin],
  });

  return labels.map((label, i) => ({ label, color: barColors[i] }));
}

const FOOTPRINT_KIND_LABELS = ["CliChild", "Elevation", "Network", "Other"];

/** Footprint log timeline — a swimlane scatter (one lane per Kind, x = minutes
 * elapsed since scan start) built from real per-entry timestamps rather than
 * a bucketed/binned line, since footprint events are sparse discrete
 * occurrences, not a continuous trend (dataviz skill: don't force a line
 * chart's smoothing job onto a handful of point-in-time events). */
export function renderFootprintTimelineChart(canvas, entriesWithElapsed, scanDurationMinutes) {
  const colors = readThemeColors();
  const palette = categoricalSeriesColors();
  const datasets = FOOTPRINT_KIND_LABELS.map((kind, i) => ({
    label: kind,
    data: entriesWithElapsed
      .filter((e) => e.Kind === kind)
      .map((e) => ({ x: e.elapsedMinutes, y: i, detail: e.Detail, moduleId: e.ModuleId, ts: e.TimestampUtc })),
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
          title: { display: true, text: "Minutes elapsed since scan start", color: colors.textMuted, font: { family: "Inter", size: 11 } },
          grid: { color: colors.borderRest },
          ticks: { color: colors.textMuted, font: { family: "Inter", size: 10 } },
          border: { display: false },
        },
        y: {
          min: -0.5,
          max: FOOTPRINT_KIND_LABELS.length - 0.5,
          ticks: {
            stepSize: 1,
            color: colors.textSecondary,
            font: { family: "Inter", size: 11 },
            callback: (value) => FOOTPRINT_KIND_LABELS[value] ?? "",
          },
          grid: { color: colors.borderRest },
          border: { display: false },
        },
      },
      plugins: {
        legend: {
          display: true,
          position: "bottom",
          labels: { color: colors.textSecondary, font: { family: "Inter", size: 11 }, boxWidth: 10, boxHeight: 10 },
        },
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
