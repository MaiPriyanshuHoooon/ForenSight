

const cached = { screen: null, print: null };


const themeListeners = new Set();


const themeStyleRefs = new Set();


function themeChanged() {
  cached.screen = null;
  for (const apply of themeStyleRefs) if (!apply()) themeStyleRefs.delete(apply);
  for (const fn of themeListeners) fn();
}


// A live OS flip matters only while nothing is saved, but an explicit choice just redraws identically.
globalThis.matchMedia?.("(prefers-color-scheme: light)").addEventListener?.("change", themeChanged);











// --- A1 fix (docs/decisions/critical-hits-thumbnails.md §0.2): the single
// place that resolves a Fact to one of the four fixed UI.md §1 severity
// tiers, and the single badge/highest-tier helpers built on top of it.
// Every call site that used to branch on `Fact.Classification`
// (`SystemContextMetric`/`ThreatAnomaly`, a collector-set binary — never the
// real severity) routes through here instead: facts-table.js's sub-module
// header badge, filter-search.js's match-card badge, and critical-hits.js's
// filter + row badge all call `severityTier`/`severityBadge` rather than
// re-deriving the mapping three separate times.

/** Resolves one Fact to a lowercase tier key ("low"|"medium"|"high"|
 * "critical") matching the CSS classes in style.css (`severity-<tier>`).
 * `Fact.Severity` (the real 4-tier enum, set only by analyzers — collectors
 * leave it null/absent) wins when present. `CriticalFde`/`CriticalIoc` are
 * two distinct finding CLASSES on the SAME Critical UI tier (Fact.cs's own
 * doc comment), never split into extra tiers here.
 * Facts with no `Severity` at all (plain collector facts, or older payloads
 * from before Severity existed) fall back to the same conservative
 * Classification-based heuristic the old badge used, so they still render
 * sanely: `ThreatAnomaly` -> high, `SystemContextMetric` -> low. */
export function severityTier(fact) {
  switch (fact?.Severity) {
    case "Medium":
      return "medium";
    case "High":
      return "high";
    case "CriticalFde":
    case "CriticalIoc":
      return "critical";
    case "Low":
      return "low";
    default:
      return fact?.Classification === "ThreatAnomaly" ? "high" : "low";
  }
}



const TIER_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

/** Highest tier present across a set of facts — for a badge that represents
 * a whole sub-artifact (many facts, each independently tiered) rather than
 * one fact. */
export function highestSeverityTier(facts) {
  let best = "low";
  for (const fact of facts) {
    const tier = severityTier(fact);
    if (TIER_RANK[tier] > TIER_RANK[best]) best = tier;
  }
  return best;
}
