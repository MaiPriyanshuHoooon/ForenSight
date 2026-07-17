// Single source of truth for color values used outside CSS (Chart.js draws to
// a <canvas>, so it needs real color strings, not classes). Reads Tailwind's
// generated custom properties off :root instead of duplicating the UI.md hex
// values a second time in JS — style.css's @theme block stays the only place
// a color is ever spelled out.
const TOKENS = [
  "bg-base",
  "bg-surface",
  "bg-tertiary",
  "glass-border",
  "border-rest",
  "accent-cyan",
  "glow-blue",
  "secondary-violet",
  "success-emerald",
  "warning-amber",
  "high-rose",
  "critical-red",
  "low-slate",
  "text-primary",
  "text-secondary",
  "text-muted",
];

let cached = null;

export function readThemeColors() {
  if (cached) return cached;
  const style = getComputedStyle(document.documentElement);
  const out = {};
  for (const token of TOKENS) {
    const camel = token.replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    out[camel] = style.getPropertyValue(`--color-${token}`).trim() || "#64748b";
  }
  cached = out;
  return out;
}

/** UI.md §8 general chart series order — used for non-severity categorical
 * charts (e.g. footprint-by-kind). Severity charts must use severityColor()
 * instead; never this order. */
export function categoricalSeriesColors() {
  const c = readThemeColors();
  return [c.accentCyan, c.secondaryViolet, c.warningAmber, c.successEmerald, c.lowSlate];
}

/** Mixes a hex color toward white (amount 0-1) — one step of the §8 v2.3
 * "lightened/darkened steps" extension once the 5-color base palette repeats. */
function lightenHex(hex, amount) {
  const n = hex.replace("#", "");
  const r = parseInt(n.slice(0, 2), 16);
  const g = parseInt(n.slice(2, 4), 16);
  const b = parseInt(n.slice(4, 6), 16);
  const mix = (c) => Math.round(c + (255 - c) * amount);
  return `rgb(${mix(r)}, ${mix(g)}, ${mix(b)})`;
}

/** Mixes a hex color toward black (amount 0-1) — the alternating "darkened"
 * step, so the palette doesn't just fade to white as categories pile up. */
function darkenHex(hex, amount) {
  const n = hex.replace("#", "");
  const r = parseInt(n.slice(0, 2), 16);
  const g = parseInt(n.slice(2, 4), 16);
  const b = parseInt(n.slice(4, 6), 16);
  const mix = (c) => Math.round(c * (1 - amount));
  return `rgb(${mix(r)}, ${mix(g)}, ${mix(b)})`;
}

/** UI.md §8 v2.3 categorical color rule: each category (index in a chart's
 * own category order) gets a DISTINCT color, cycling the 5-color series order
 * and then lightened/darkened steps of it once the base palette repeats — a
 * chart with >5 categories no longer collapses back to solid cyan. */
export function categoricalColorFor(index) {
  const base = categoricalSeriesColors();
  const cycle = Math.floor(index / base.length);
  const color = base[index % base.length];
  if (cycle === 0) return color;
  const step = Math.min(0.18 * cycle, 0.6);
  return cycle % 2 === 1 ? lightenHex(color, step) : darkenHex(color, step);
}

// Assignment is process-wide (module-level state, not per-call), keyed by
// label and first-seen order — so a sub-artifact keeps the same color
// everywhere it's drawn: the global Dashboard's chart, the Modules overview,
// and every individual module's own dashboard all call categoricalColorMap
// with their own local label order, and once >1 module exists those orders
// disagree (module A's sub-artifacts interleave with module B's). Resetting
// the index to 0 on every call (the old behavior) made colors diverge
// between those call sites; a shared registry that only ever grows fixes it.
const globalColorAssignments = new Map();
let nextGlobalColorIndex = 0;

/** Stable label -> color map for a categorical chart family that can be
 * re-rendered in multiple structures (e.g. facts-per-sub-artifact's
 * bar/sunburst/treemap trio, UI.md §8 v2.3's chart ⋮ switcher) AND across
 * different call sites (global Dashboard vs. Modules overview vs. a single
 * module's own dashboard). Colors are assigned once per label, in first-seen
 * order across the whole report render, and never reassigned — order within
 * `labelsInCanonicalOrder` need not match a particular chart's own sort
 * (e.g. the bar chart sorts by count, the treemap groups by module), only
 * the mapping matters. */
export function categoricalColorMap(labelsInCanonicalOrder) {
  const map = new Map();
  labelsInCanonicalOrder.forEach((label) => {
    if (!globalColorAssignments.has(label)) {
      globalColorAssignments.set(label, categoricalColorFor(nextGlobalColorIndex));
      nextGlobalColorIndex += 1;
    }
    map.set(label, globalColorAssignments.get(label));
  });
  return map;
}

/** UI.md §1 fixed severity mapping — same color everywhere, never reused for
 * anything else. */
export function severityColor(tier) {
  const c = readThemeColors();
  switch (tier) {
    case "low":
      return c.lowSlate;
    case "medium":
      return c.warningAmber;
    case "high":
      return c.highRose;
    case "critical":
      return c.criticalRed;
    default:
      return c.lowSlate;
  }
}

/** Fixed severity order + colors, Low -> Critical (UI.md §1). Severity charts
 * always use this, never `categoricalSeriesColors()`. */
export function severityPalette() {
  return [
    { tier: "Low", color: severityColor("low") },
    { tier: "Medium", color: severityColor("medium") },
    { tier: "High", color: severityColor("high") },
    { tier: "Critical", color: severityColor("critical") },
  ];
}
