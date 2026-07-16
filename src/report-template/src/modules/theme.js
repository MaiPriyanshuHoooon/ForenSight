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
