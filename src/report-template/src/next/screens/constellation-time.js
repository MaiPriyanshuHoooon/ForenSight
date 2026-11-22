// Weekly time index over every fact: per module+sub-artifact series (all / Medium+ / High+), shared by the scrubber, the node counts and the stacked timeline. Pure, no DOM.
import { tierOf } from "./constellation-model.js";
import { findFirstUse } from "./first-use.js";
export { findFirstUse };

export const WEEK = 604800000, DAY = 86400000;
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
export async function buildTimeIndex(facts, { limit = Date.now() + 365 * 86400000, slice = 12, firstUse = null, off = 0 } = {}) {
  const pre = { total: 0, series: new Map(), mod: new Map() }, fu = firstUse != null ? Math.floor((firstUse + off - START) / DAY) : null;   // days are the target's local days (off = Story's local offset)
  const nD = Math.ceil((limit - START) / DAY) + 1, dser = new Map(), dtot = new Int32Array(nD), dsev = { med: new Int32Array(nD), high: new Int32Array(nD), crit: new Int32Array(nD) };
  const nW = Math.ceil((limit - START) / WEEK) + 1, fieldOf = new Map(), series = new Map(), total = new Int32Array(nW), mod = new Map();
  const und = new Map();   // per module+sub: rows with no valid in-range date, by cumulative tier
  let dated = 0, undated = 0, t0 = performance.now();
  for (let i = 0; i < facts.length; i++) {
    const f = facts[i], F = f.Fields ?? {}, key = keyOf(f.ModuleId, f.SubArtifact);
    let fld = fieldOf.get(key);
    if (fld === undefined) { fld = timeField(F); if (fld) fieldOf.set(key, fld); }
    const v = fld ? F[fld] : null, t = typeof v === "string" && ISO.test(v) ? MS(v) : NaN;
    if (!(t >= START && t <= limit)) {
      undated++;
      let u = und.get(key); if (!u) und.set(key, (u = { all: 0, sc: 0, med: 0, high: 0, crit: 0 }));
      const r0 = tierOf(f); u.all++; if (r0) u.sc++; if (r0 === "medium" || r0 === "high" || r0 === "critical") u.med++; if (r0 === "high" || r0 === "critical") u.high++; if (r0 === "critical") u.crit++;
    }
    else if (fu != null && Math.floor((t + off - START) / DAY) < fu) {   // dated before first use: evidence, kept apart from the weekly series
      pre.series.set(key, 1); pre.total++; pre.mod.set(f.ModuleId, (pre.mod.get(f.ModuleId) ?? 0) + 1);
      dated++;
    } else {
      const dd = Math.floor((t + off - START) / DAY); let ds = dser.get(key);
      if (!ds) dser.set(key, (ds = { all: new Int32Array(nD), sc: new Int32Array(nD), med: new Int32Array(nD), high: new Int32Array(nD), crit: new Int32Array(nD) }));
      { const r2 = tierOf(f); ds.all[dd]++; dtot[dd]++; if (r2) ds.sc[dd]++; if (r2 === "medium" || r2 === "high" || r2 === "critical") { ds.med[dd]++; dsev.med[dd]++; } if (r2 === "high" || r2 === "critical") { ds.high[dd]++; dsev.high[dd]++; } if (r2 === "critical") { ds.crit[dd]++; dsev.crit[dd]++; } }
      const w = Math.floor((t + off - START) / WEEK); let s = series.get(key);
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
  if (firstUse != null) w0 = Math.max(0, Math.floor(fu * DAY / WEEK));   // the list starts at the first-use week
  const d0 = fu != null ? fu : w0 * 7, d1 = Math.floor((Math.min(limit, Date.now()) + off - START) / DAY);
  return { nW, w0, w1: Math.max(w1, w0 + 1), fieldOf, series, mod, total, sev, dated, undated, firstUse, pre, dser, dtot, dsev, d0, d1, off, und, limit };
}

/** One period rule for counts and rows: a row with no valid in-range date in its sub's time field is undated and always included; a dated row only when its day is inside the period. */
export function inPeriod(T, key, f, period) {
  if (!period || !T) return true;
  const fld = T.fieldOf.get(key), v = fld ? f.Fields?.[fld] : null, raw = typeof v === "string" && ISO.test(v) ? MS(v) : NaN;
  if (!(raw >= START && raw <= T.limit)) return true;
  const t = raw + T.off;
  return t >= dayMs(period.d0) && t < dayMs(period.d1 + 1);
}
/** Count of exactly one tier from cumulative getters g("all"|"sc"|"med"|"high"|"crit"). */
export const tierCount = (g, t) => (t === 0 ? g("all") : t === 1 ? g("sc") - g("med") : t === 2 ? g("med") - g("high") : t === 3 ? g("high") - g("crit") : g("crit"));
/** Empty-state sentence naming only the filters in force. */
export const emptyText = (subject, sev, period) => `No ${subject} ${[sev ? "at this severity" : "", period ? "in the selected period" : ""].filter(Boolean).join(" ") || "recorded"}.`;
export const weekMs = (w) => START + w * WEEK;
export const sumRange = (arr, a, b) => { let n = 0; for (let w = Math.max(0, a); w <= Math.min(arr.length - 1, b); w++) n += arr[w]; return n; };
export const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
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

// ---- the calendar rail: days since START are the unit of a period, {d0,d1} inclusive; everything below is pure
export const dayMs = (d) => START + d * DAY;
export const dayIndex = (y, m, dd) => Math.floor((Date.UTC(y, m, dd) - START) / DAY);
const ymd = (d) => { const x = new Date(dayMs(d)); return [x.getUTCFullYear(), x.getUTCMonth(), x.getUTCDate()]; };
/** Years from first use to today, oldest first, each with its day span and the share of the rail's height it gets (proportional to its days, partial first and current years included). */
export function yearSpans(T) {
  const y0 = ymd(T.d0)[0], y1 = ymd(T.d1)[0], out = [], total = T.d1 - T.d0 + 1;
  for (let yr = y0; yr <= y1; yr++) { const d0 = Math.max(T.d0, dayIndex(yr, 0, 1)), d1 = Math.min(T.d1, dayIndex(yr, 11, 31)); out.push({ yr, d0, d1, days: d1 - d0 + 1, share: (d1 - d0 + 1) / total }); }
  return out;
}
/** A month's days clipped to first use .. today, or null when none of it is in range. */
export function monthSpan(T, y, m) { const d0 = Math.max(T.d0, dayIndex(y, m, 1)), d1 = Math.min(T.d1, dayIndex(y, m + 1, 0)); return d0 <= d1 ? { d0, d1 } : null; }
export function yearSpan(T, y) { const d0 = Math.max(T.d0, dayIndex(y, 0, 1)), d1 = Math.min(T.d1, dayIndex(y, 11, 31)); return d0 <= d1 ? { d0, d1 } : null; }
/** A click or a drag between two days is the range between them, whichever came first; shift extends the anchor to the clicked span. */
export const rangeOf = (a, b) => ({ d0: Math.min(a, b), d1: Math.max(a, b) });
export const extendPeriod = (anchor, p) => ({ d0: Math.min(anchor.d0, p.d0), d1: Math.max(anchor.d1, p.d1) });
/** A period covering the whole first-use .. today span is All time (null). */
export const normalizePeriod = (T, p) => (p && p.d0 <= T.d0 && p.d1 >= T.d1 ? null : p);
const FULL = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const dayName = (d) => { const [y, m, dd] = ymd(d); return `${dd} ${FULL[m]} ${y}`; };
/** "12 March 2025", "March 2025", "2025" or "12 March 2025 to 3 June 2025" for a period. */
export function describePeriod(T, p) {
  if (!p) return "All time"; if (p.d0 === p.d1) return dayName(p.d0);
  const [y0, m0] = ymd(p.d0), [y1, m1] = ymd(p.d1), ms = y0 === y1 && m0 === m1 ? monthSpan(T, y0, m0) : null, ys = y0 === y1 ? yearSpan(T, y0) : null;
  if (ys && ys.d0 === p.d0 && ys.d1 === p.d1) return String(y0);
  if (ms && ms.d0 === p.d0 && ms.d1 === p.d1) return `${FULL[m0]} ${y0}`;
  return `${dayName(p.d0)} to ${dayName(p.d1)}`;
}
/** Week bins (7 days each, from the span's first day) of a year with their counts, for the year button's heat strip. */
export function weekBins(T, span) {
  const out = [];
  for (let d = span.d0; d <= span.d1; d += 7) { const e = Math.min(span.d1, d + 6); out.push({ d0: d, d1: e, tot: sumRange(T.dtot, d, e), med: sumRange(T.dsev.med, d, e), high: sumRange(T.dsev.high, d, e), crit: sumRange(T.dsev.crit, d, e) }); }
  return out;
}
/** One month as a Monday-first grid: `offset` blank cells, then one cell per day (valid only inside first use .. today), and the number of week rows. */
export function monthGrid(T, y, m) {
  const first = dayIndex(y, m, 1), n = dayIndex(y, m + 1, 0) - first + 1, offset = (new Date(Date.UTC(y, m, 1)).getUTCDay() + 6) % 7, days = [];
  for (let i = 0; i < n; i++) { const d = first + i, ok = d >= T.d0 && d <= T.d1; days.push({ d, ok, tot: ok ? T.dtot[d] : 0, med: ok ? T.dsev.med[d] : 0, high: ok ? T.dsev.high[d] : 0, crit: ok ? T.dsev.crit[d] : 0 }); }
  return { y, m, name: FULL[m], offset, days, rows: Math.ceil((offset + n) / 7) };
}
