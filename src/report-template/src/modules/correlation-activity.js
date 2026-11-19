import { toLocal, dayIndex, hourOf, maxOf } from "./correlation-ui.js";

// Activity (gateway correlation-engine.md §3.9): the calendar and hour heatmap, built from the engine's Activity Day facts —
// one per (account, UTC day), 96 quarter-hour counts of projected acts. Zone conversion happens here, in the browser.

/** Mirrors OsArtifactRiskAnalyzer.MinimumSessionsForBaseline / QuietHourShare; tests/fixtures/quiet-hours/cases.json pins both sides. */
export const MIN_EVENTS = 200;
export const QUIET_SHARE = 0.05;

/** Quiet local hours: under 5% of the busiest hour, judged only once there are at least 200 events; null when not assessed. */
export function quietHours(hourCounts) {
  const total = hourCounts.reduce((a, b) => a + b, 0);
  if (total < MIN_EVENTS) return null;
  const busiest = maxOf(hourCounts);
  return hourCounts.map((n) => n < busiest * QUIET_SHARE);
}



/** Turns Activity Day facts into display-zone buckets. Rebuild after a zone switch. */
export function buildActivity(facts) {
  const buckets = [];
  const accounts = new Map();
  for (const f of facts) {
    const acct = f.Fields?.account || "Unattributed";
    const day = Date.parse(`${f.Fields?.day_utc}T00:00:00Z`);
    const counts = String(f.Fields?.quarter_hour_counts ?? "").split(",").map(Number);
    if (Number.isNaN(day) || counts.length !== 96) continue;
    counts.forEach((n, q) => {
      if (!(n > 0)) return;
      const lt = toLocal(day + q * 9e5);
      buckets.push({ acct, lt, n });
      accounts.set(acct, (accounts.get(acct) ?? 0) + n);
    });
  }
  let minDay = Infinity, maxDay = -Infinity;
  const allHours = new Array(24).fill(0);
  for (const b of buckets) {
    const d = dayIndex(b.lt);
    if (d < minDay) minDay = d;
    if (d > maxDay) maxDay = d;
    allHours[hourOf(b.lt)] += b.n;
  }
  return {
    buckets,
    accounts: [...accounts.entries()].sort((a, b) => b[1] - a[1]).map(([a]) => a),
    minDay: buckets.length ? minDay : null,
    maxDay: buckets.length ? maxDay : null,
    totalEvents: allHours.reduce((a, b) => a + b, 0),
    // Machine-relative, like the engine: every account counts towards what is normal for this PC.
    quiet: quietHours(allHours),
  };
}




