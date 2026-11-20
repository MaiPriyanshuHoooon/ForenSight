import { displayParts, fmtInstant } from "./dom.js";

// Shared drawing helpers for the Correlation page. Every value from a fact reaches the DOM as text, never markup.

export const TIER_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
export const TIER_LABEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

/** A fact value that carries nothing ("None"/"null" are how collectors write a missing value). */
export const ABSENT = (v) => v == null || v === "" || v === "None" || v === "null";
export const clip = (t, n) => (t.length > n ? `${t.slice(0, n - 1)}…` : t);
/** Ellipsise text to a pixel width with the 2d context's current font; binary search on a 512-char cap, so a hostile label cannot stall a draw. */
export const ellipsize = (g, text, px) => {
  const t = text.length > 512 ? text.slice(0, 512) : text;
  if (t === text && g.measureText(t).width <= px) return t;
  let lo = 1, hi = t.length;
  while (lo < hi) { const m = (lo + hi + 1) >> 1; if (g.measureText(t.slice(0, m) + "…").width <= px) lo = m; else hi = m - 1; }
  return t.slice(0, lo) + "…";
};
export const maxOf = (xs, floor = -Infinity) => { let m = floor; for (const x of xs) if (x > m) m = x; return m; };
/** Whether a record's account passes the account filter; a record naming none is "Unattributed", as in Activity Day. */
export const onAccount = (account, filter) => filter === "all" || (account || "Unattributed") === filter;

// ---- time in the display zone -------------------------------------------------------------------

export const DAY = 864e5;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const p2 = (n) => String(n).padStart(2, "0");

/** An instant moved onto the display zone's wall clock, so day/hour arithmetic is plain UTC maths on it. */
export function toLocal(ms) {
  return ms + displayParts(ms).offsetMinutes * 60000;
}
export const dayIndex = (lt) => Math.floor(lt / DAY);
export const hourOf = (lt) => Math.floor((((lt % DAY) + DAY) % DAY) / 36e5);

/** Short card stamp in the display zone: "19 Oct 21:08". */
export function shortWhen(ms) {
  if (ms == null) return "No time recorded";
  const lt = toLocal(ms), t = new Date(lt);
  return `${p2(t.getUTCDate())} ${MON[t.getUTCMonth()]} ${p2(t.getUTCHours())}:${p2(t.getUTCMinutes())}`;
}

/** Full stamp, through the same formatter every table uses. */
export const fullWhen = (iso) => (iso ? fmtInstant(iso) : "No time recorded");

// ---- tooltip ------------------------------------------------------------------------------------

/** Leaf name of a path or command line: what a person would call the program or file. */
export function leaf(item) {
  if (!item) return "";
  let t = String(item).trim();
  if (t.startsWith('"')) { const end = t.indexOf('"', 1); t = end > 1 ? t.slice(1, end) : t.slice(1); }
  const s = t.replace(/\\/g, "/").replace(/\/+$/, "");
  if (s.includes("://")) return t;
  const cut = s.lastIndexOf("/");
  return cut >= 0 && cut < s.length - 1 ? s.slice(cut + 1) : t;
}

// ---- overlay, expand buttons, pagination, pinch ---------------------------------------------------

