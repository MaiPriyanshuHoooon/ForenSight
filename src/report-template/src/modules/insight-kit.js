// Shared bits for the computer insight views (assessment hero, timeline, data movement, user activity): colours, time in the
// display zone, the one-line empty state, the structure switcher and the segmented toggle. Cards come from phone-viz-kit.
import { toLocal } from "./correlation-ui.js";

export const WDAY = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const SEV_NAME = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

export const parseJ = (v, def) => { if (v == null || v === "") return def; if (typeof v !== "string") return v; try { return JSON.parse(v); } catch { return def; } };
export const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
export const ms = (iso) => { const t = iso ? Date.parse(iso) : NaN; return Number.isNaN(t) ? null : t; };
const p2 = (n) => String(n).padStart(2, "0");
export const hm = (t) => { const d = new Date(toLocal(t)); return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`; };
export const dkey = (t) => new Date(toLocal(t)).toISOString().slice(0, 10);
export const dlabel = (key) => { const d = new Date(`${key}T00:00:00Z`); return `${WDAY[d.getUTCDay()]} ${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
export const when = (t) => (t == null ? "No time recorded" : `${dlabel(dkey(t))}, ${hm(t)}`);
export const base = (p) => String(p ?? "").split(/[\\/]/).filter(Boolean).pop() ?? "";

export const safeDecode = (s) => { try { return decodeURIComponent(s); } catch { return s; } };
/** Service accounts that are never a person. */
export const SYSTEM_ACCT = /^(SYSTEM|NETWORK SERVICE|LOCAL SERVICE|localsystem|Unattributed)$/i;
/** Files the person opened, from LNK / Jump List / XBEL / MRU facts, one per path (first seen): [{ f, F, p }]. */
export function openedFiles(facts) {
  const out = [], seen = new Set();
  for (const f of facts) {
    if (!/LNK|Jump ?List|^Recent Files \(XBEL\)$|^Recent Items \(MRU\)$/i.test(f.SubArtifact)) continue;
    const F = f.Fields ?? {}, p = F.target_path ?? F.path ?? (F.href ? safeDecode(String(F.href).replace(/^file:\/\//, "")) : null);
    if (!p || seen.has(p.toLowerCase())) continue;
    seen.add(p.toLowerCase());
    out.push({ f, F, p });
  }
  return out;
}
