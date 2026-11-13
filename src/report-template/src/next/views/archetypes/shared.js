// Helpers shared by the conversation, people, ledger, content, timeline, shelf and chain views.
import { el, icon } from "../ui.js";
import { displayParts } from "../../../modules/dom.js";

/** First populated Fields value among keys (null/""/"None" skipped). */
export const fx = (f, ...ks) => { const x = f.Fields ?? f; for (const k of ks) { const v = x[k]; if (v != null && v !== "" && v !== "None") return v; } return null; };
export const msOf = (v) => { const t = typeof v === "string" ? Date.parse(v) : NaN; return Number.isNaN(t) || t < 86400e3 * 365 ? null : t; };
export const pad2 = (n) => String(n).padStart(2, "0");
export const hhmm = (ms) => { const p = displayParts(ms); return `${pad2(p.hour)}:${pad2(p.minute)}`; };
export const dayKey = (ms) => displayParts(ms).day;
export const dayLabel = (key) => { const [y, m, d] = key.split("-").map(Number); return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }); };
export const shortDay = (ms) => { const [y, m, d] = dayKey(ms).split("-").map(Number); return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" }); };
export const fmtDur = (s) => { s = Math.round(Number(s) || 0); const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60); return h ? `${h}:${pad2(m)}:${pad2(s % 60)}` : `${m}:${pad2(s % 60)}`; };
export const splitList = (v, re = /\s*[;|]\s*/) => String(v ?? "").split(re).map((s) => s.trim()).filter(Boolean);
export const nice = (s) => String(s ?? "").replace(/[_-]+/g, " ").replace(/^\w/, (c) => c.toUpperCase());
export const trunc = (s, n) => { s = String(s ?? ""); return s.length > n ? `${s.slice(0, n)}…` : s; };

const hash = (s) => { let h = 0; for (const c of String(s)) h = (h * 31 + c.codePointAt(0)) | 0; return Math.abs(h); };
/** Quiet categorical colour from the theme's data palette (never a severity hue). */
export const hueOf = (s) => `var(--cat-${1 + (hash(s) % 5)})`;
export const monogram = (name, cls = "") => el("span", { class: `sh-mono ${cls}`, style: `--c:${hueOf(name)}`, "aria-hidden": "true" }, (String(name).match(/[\p{L}\p{N}]/u) ?? ["?"])[0].toUpperCase());

/** Search field in the shared filter-bar style. */
export function searchBox(onInput, placeholder = "Search") {
  const q = el("input", { type: "search", class: "vw-input", placeholder, "aria-label": placeholder });
  q.addEventListener("input", () => onInput(q.value.trim().toLowerCase()));
  return el("span", { class: "vw-search" }, [icon("search"), q]);
}
/** Module ids that carry a given sub-artifact in this report. */
export const modulesWith = (app, sub) => [...(app.index ?? [])].filter(([, subs]) => subs.has(sub)).map(([id]) => id);
export const sparkTicks = (times, lo, hi, w = 120, h = 20) => {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", `0 0 ${w} ${h}`); s.setAttribute("class", "sh-spark"); s.setAttribute("aria-hidden", "true");
  const span = Math.max(1, hi - lo);
  for (const t of times) { const r = document.createElementNS(NS, "rect"); r.setAttribute("x", Math.min(w - 3, Math.max(0, ((t - lo) / span) * (w - 3)))); r.setAttribute("y", 3); r.setAttribute("width", 3); r.setAttribute("height", h - 6); r.setAttribute("rx", 1.5); s.appendChild(r); }
  return s;
};
