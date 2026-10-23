// Per-column filter + sort logic for the facts table: pure functions, no DOM (UI is column-filter-ui.js).
import { isInstant } from "./dom.js";

export const CHOICE_MAX = 12;
const NUM = /^-?\d+(\.\d+)?$/;
const blank = (v) => v == null || v === "";

/** `disp` maps a raw value to what the table shows, so choices and text matches use the decoded text. Infers a column's filter kind from its values: time | number | choice | text, or null when all blank. */
export function inferColumn(values, disp = (v) => v) {
  let allTime = true, allNum = true, n = 0;
  const counts = new Map();
  let overflow = false;
  for (const v of values) {
    if (blank(v)) continue;
    n++;
    if (allTime && !isInstant(v)) allTime = false;
    if (allNum && !(typeof v === "number" || (typeof v === "string" && NUM.test(v.trim())))) allNum = false;
    if (!overflow) {
      const k = String(disp(v));
      counts.set(k, (counts.get(k) ?? 0) + 1);
      if (counts.size > CHOICE_MAX) overflow = true;
    }
    if (!allTime && !allNum && overflow) break;
  }
  if (n === 0) return null;
  if (allTime) return { kind: "time" };
  if (allNum) return { kind: "number" };
  if (!overflow) return { kind: "choice", choices: [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])) };
  return { kind: "text" };
}

export const newColumnState = () => ({ sel: new Set(), min: null, max: null, from: null, to: null, has: "", not: "" });

export function isActive(kind, s) {
  if (kind === "time") return s.from != null || s.to != null;
  if (kind === "number") return s.min != null || s.max != null;
  if (kind === "choice") return s.sel.size > 0;
  return s.has !== "" || s.not !== "";
}

const numOf = (v) => (typeof v === "number" ? v : NUM.test(String(v).trim()) ? Number(v) : NaN);

/** True when one raw cell value satisfies this column's filter. */
export function cellPasses(kind, s, raw, disp = (v) => v) {
  if (kind === "time" || kind === "number") {
    const [lo, hi] = kind === "time" ? [s.from, s.to] : [s.min, s.max];
    if (lo == null && hi == null) return true;
    const x = blank(raw) ? NaN : kind === "time" ? Date.parse(raw) : numOf(raw);
    return !Number.isNaN(x) && (lo == null || x >= lo) && (hi == null || x <= hi);
  }
  if (kind === "choice") return s.sel.size === 0 || s.sel.has(blank(raw) ? "" : String(disp(raw)));
  const t = blank(raw) ? "" : String(disp(raw)).toLowerCase();
  return (s.has === "" || t.includes(s.has)) && (s.not === "" || !t.includes(s.not));
}

/** active: Map(column -> {kind, state, disp?}). All active column filters AND together. */
export function rowPasses(fields, active) {
  for (const [col, { kind, state, disp }] of active) if (!cellPasses(kind, state, fields?.[col], disp)) return false;
  return true;
}

/** Stable sort of entries by one column; blanks always last. dir is "asc" or "desc". */
export function sortRows(entries, col, kind, dir) {
  const key = (e) => {
    const v = e.fact.Fields?.[col];
    if (blank(v)) return null;
    const k = kind === "time" ? Date.parse(v) : kind === "number" ? numOf(v) : String(v).toLowerCase();
    return typeof k === "number" && Number.isNaN(k) ? null : k;
  };
  const sign = dir === "desc" ? -1 : 1;
  return entries.map((e, i) => ({ e, i, k: key(e) })).sort((a, b) =>
    (a.k == null) - (b.k == null) || (a.k == null ? 0 : sign * (a.k < b.k ? -1 : a.k > b.k ? 1 : 0)) || a.i - b.i).map((x) => x.e);
}
