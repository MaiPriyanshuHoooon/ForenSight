// Weekly time index over every fact: per module+sub-artifact series (all / Medium+ / High+), shared by the scrubber, the node counts and the stacked timeline. Pure, no DOM.
import { tierOf } from "./constellation-model.js";
import { findFirstUse } from "./first-use.js";
export { findFirstUse };

export const WEEK = 604800000;
export const START = Date.UTC(1995, 0, 2);
const ISO = /^\d{4}-\d\d-\d\d(?:[T ]|$)/;   // date-only values (a day column) count as timestamps
const KEYISH = /(time|date|utc|created|modified|accessed|last|first|start|_at$|when)/i;
export const keyOf = (moduleId, sub) => `${moduleId}\u0001${sub}`;
const MS = (v) => { const t = Date.parse(String(v)); return Number.isFinite(t) ? t : NaN; };

/** The field holding a row's time: timestamp-looking names first, any ISO value otherwise. */
export function timeField(F) {
  let any = null;
  for (const k in F) { const v = F[k]; if (typeof v !== "string" || !ISO.test(v)) continue; if (KEYISH.test(k)) return k; any ??= k; }
  return any;
}

/** { nW, w0, w1, fieldOf, series: Map<key,{all,sc,med,high,crit}>, sev:{med,high,crit} (all subs), mod: Map<moduleId,Int32Array>, total: Int32Array, dated, undated }; w0..w1 trims the 0.2% tails so one junk date cannot stretch the ruler. */
export async function buildTimeIndex(facts, { limit = Date.now() + 365 * 86400000, slice = 12, firstUse = null } = {}) {
  const pre = { total: 0, med: 0, high: 0, crit: 0, series: new Map(), mod: new Map() };
  const nW = Math.ceil((limit - START) / WEEK) + 1, fieldOf = new Map(), series = new Map(), total = new Int32Array(nW), mod = new Map();
  let dated = 0, undated = 0, t0 = performance.now();
  for (let i = 0; i < facts.length; i++) {
    const f = facts[i], F = f.Fields ?? {}, key = keyOf(f.ModuleId, f.SubArtifact);
    let fld = fieldOf.get(key);
    if (fld === undefined) { fld = timeField(F); if (fld) fieldOf.set(key, fld); }
    const v = fld ? F[fld] : null, t = typeof v === "string" && ISO.test(v) ? MS(v) : NaN;
    if (!(t >= START && t <= limit)) { undated++; }
    else if (firstUse != null && t < firstUse) {   // dated before first use: evidence, kept apart from the weekly series
      const r = tierOf(f); let p = pre.series.get(key); if (!p) pre.series.set(key, (p = { all: 0, sc: 0, med: 0, high: 0, crit: 0 }));
      p.all++; pre.total++; pre.mod.set(f.ModuleId, (pre.mod.get(f.ModuleId) ?? 0) + 1); if (r) p.sc++; if (r === "medium" || r === "high" || r === "critical") { p.med++; pre.med++; } if (r === "high" || r === "critical") { p.high++; pre.high++; } if (r === "critical") { p.crit++; pre.crit++; }
      dated++;
    } else {
      const w = Math.floor((t - START) / WEEK); let s = series.get(key);
      if (!s) series.set(key, (s = { all: new Int32Array(nW), sc: new Int32Array(nW), med: new Int32Array(nW), high: new Int32Array(nW), crit: new Int32Array(nW) }));
      s.all[w]++; total[w]++; const r = tierOf(f); if (r) s.sc[w]++; if (r === "medium") s.med[w]++; else if (r === "high" || r === "critical") { s.med[w]++; s.high[w]++; if (r === "critical") s.crit[w]++; }
      dated++;
    }
    if ((i & 1023) === 0 && performance.now() - t0 > slice) { await new Promise((r) => setTimeout(r, 0)); t0 = performance.now(); }
  }
  const sev = { med: new Int32Array(nW), high: new Int32Array(nW), crit: new Int32Array(nW) };
  for (const [key, s] of series) { const id = key.split("\u0001")[0]; let m = mod.get(id); if (!m) mod.set(id, (m = new Int32Array(nW))); for (let w = 0; w < nW; w++) { m[w] += s.all[w]; sev.med[w] += s.med[w]; sev.high[w] += s.high[w]; sev.crit[w] += s.crit[w]; } }
  let acc = 0, w0 = 0, w1 = nW - 1; const lo = dated * 0.002, hi = dated * 0.998;
  for (let w = 0; w < nW; w++) { acc += total[w]; if (acc <= lo) w0 = w; if (acc < hi) w1 = w + 1; }
  w1 = Math.min(nW - 1, Math.max(w1, w0 + 1));
  if (firstUse != null) w0 = Math.max(0, Math.floor((firstUse - START) / WEEK));   // the list starts at the first-use week
  return { nW, w0, w1: Math.max(w1, w0 + 1), fieldOf, series, mod, total, sev, dated, undated, firstUse, pre };
}

export const weekMs = (w) => START + w * WEEK;
export const sumRange = (arr, a, b) => { let n = 0; for (let w = Math.max(0, a); w <= Math.min(arr.length - 1, b); w++) n += arr[w]; return n; };
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const fmtD = (ms) => { const d = new Date(ms); return `${MONTHS[d.getUTCMonth()]} ${d.getUTCDate()}`; };
/** "Mar 2020 to Jun 2021" style label for a week range. */
export function periodLabel(a, b) {
  const x = new Date(weekMs(a)), y = new Date(weekMs(b) + WEEK - 1);
  if (x.getUTCMonth() === 0 && y.getUTCMonth() === 11 && x.getUTCFullYear() === y.getUTCFullYear()) return String(x.getUTCFullYear());
  const m = (d) => `${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
  return m(x) === m(y) ? m(x) : `${m(x)} to ${m(y)}`;
}
export const weekRangeLabel = (w) => `${fmtD(weekMs(w))} to ${fmtD(weekMs(w) + WEEK - 1)} ${new Date(weekMs(w)).getUTCFullYear()}`;

/** Series key for a minimum tier: 0 all rows, 1 scored, 2 Medium+, 3 High+, 4 Critical. */
export const SERIES_KEY = ["all", "sc", "med", "high", "crit"];
/** First week of a calendar year, as an index. */
export const yearStartWeek = (yr) => Math.floor((Date.UTC(yr, 0, 1) - START) / WEEK);

export const MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const firstWeekOn = (ms) => Math.ceil((ms - START) / WEEK);
/** Year rows (newest first) with named month rows each; weeks belong to the month their Monday falls in. Months outside the first-use..last range are not listed; a year with no rows inside the range stays as a 0 row. Each row: {kind,label,yr,a,b,tot,med,high,crit,months}. */
export function yearRows(T) {
  const y0 = new Date(weekMs(T.w0)).getUTCFullYear(), y1 = new Date(weekMs(T.w1)).getUTCFullYear(), out = [];
  const agg = (a, b) => ({ a, b, tot: sumRange(T.total, a, b), med: sumRange(T.sev.med, a, b), high: sumRange(T.sev.high, a, b), crit: sumRange(T.sev.crit, a, b) });
  for (let yr = y1; yr >= y0; yr--) {
    const a = Math.max(T.w0, firstWeekOn(Date.UTC(yr, 0, 1))), b = Math.min(T.w1, firstWeekOn(Date.UTC(yr + 1, 0, 1)) - 1);
    if (a > b) continue;
    const months = [];
    for (let mo = 0; mo < 12; mo++) { const ma = Math.max(a, firstWeekOn(Date.UTC(yr, mo, 1))), mb = Math.min(b, firstWeekOn(Date.UTC(yr, mo + 1, 1)) - 1); if (ma <= mb) months.push({ kind: "month", label: MONTH_NAMES[mo], yr, ...agg(ma, mb) }); }
    out.push({ kind: "year", label: String(yr), yr, ...agg(a, b), months });
  }
  return out;
}
