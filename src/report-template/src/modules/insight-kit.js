// Shared bits for the computer insight views (verdict hero, story, data movement, user activity): colours, time in the
// display zone, the one-line empty state, the structure switcher and the segmented toggle. Cards come from phone-viz-kit.
import { h } from "./phone-viz-kit.js";
import { toLocal } from "./correlation-ui.js";
import { openDrawer } from "./correlation-drawer.js";

export const WDAY = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** UI.md section 8 general series order. Severity charts never use it. */
export const SER = ["var(--color-accent-cyan)", "var(--color-secondary-violet)", "var(--color-warning-amber)", "var(--color-success-emerald)", "var(--color-low-slate)", "var(--color-glow-blue-light)"];
export const SEV = { low: "var(--color-low-slate)", medium: "var(--color-warning-amber)", high: "var(--color-high-rose)", critical: "var(--color-critical-red)" };
export const SEV_NAME = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

export const parseJ = (v, def) => { if (v == null || v === "") return def; if (typeof v !== "string") return v; try { return JSON.parse(v); } catch { return def; } };
export const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : 0; };
export const ms = (iso) => { const t = iso ? Date.parse(iso) : NaN; return Number.isNaN(t) ? null : t; };
const p2 = (n) => String(n).padStart(2, "0");
export const hm = (t) => { const d = new Date(toLocal(t)); return `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}`; };
export const dkey = (t) => new Date(toLocal(t)).toISOString().slice(0, 10);
export const dnum = (t) => Math.floor(toLocal(t) / 864e5);
export const dlabel = (key) => { const d = new Date(`${key}T00:00:00Z`); return `${WDAY[d.getUTCDay()]} ${d.getUTCDate()} ${MON[d.getUTCMonth()]} ${d.getUTCFullYear()}`; };
export const when = (t) => (t == null ? "no time recorded" : `${dlabel(dkey(t))}, ${hm(t)}`);
export const base = (p) => String(p ?? "").split(/[\\/]/).filter(Boolean).pop() ?? "";
export const plural = (n, one, many = `${one}s`) => `${n.toLocaleString("en-IN")} ${n === 1 ? one : many}`;

/** Nothing found: one green line, no paragraphs. */
export const none = (text) => h("div", { class: "iv-none" }, `✓ ${text}`);
/** Key/value grid (drawer bodies); empty values are skipped. */
export const kv = (rows) => h("div", { class: "cor-dgrid" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [h("span", {}, k), h("code", {}, String(v))]));
export const dlab = (t) => h("p", { class: "cor-dlab" }, t);
export const badge = (t) => h("span", { class: "cor-group" }, t);
export const pre = (lines) => h("pre", { class: "iv-pre" }, lines.join("\n"));
export const drawer = (title, ref, kids) => openDrawer(badge(title), ref, kids);
export const link = (text, href) => h("a", { class: "cor-open cor-glow iv-link", href }, text);
export const btn = (text, fn) => h("button", { type: "button", class: "cor-open cor-glow", onClick: fn }, text);

/** The three-dot structure switcher (UI.md section 8). `redraw` runs after a pick; print always uses the default structure. */
export function structTool(structs, def, redraw) {
  let cur = def, saved = null;
  const items = structs.map(([v, t]) => h("button", { type: "button", role: "menuitemradio", "aria-checked": String(v === cur), "data-v": v, onClick: () => { pick(v); shut(); } }, t));
  const menu = h("div", { class: "iv-menu", role: "menu", hidden: "hidden" }, items);
  const b = h("button", { type: "button", "aria-label": "Change structure, same data", title: "Change structure, same data", "aria-haspopup": "menu", "aria-expanded": "false", "data-a": "struct", onClick: (e) => { e.stopPropagation(); menu.hidden ? open() : shut(); } }, "⋮");
  const node = h("span", { class: "iv-kebab" }, [b, menu]);
  function open() { menu.hidden = false; b.setAttribute("aria-expanded", "true"); }
  function shut() { menu.hidden = true; b.setAttribute("aria-expanded", "false"); }
  function pick(v) { cur = v; items.forEach((i) => i.setAttribute("aria-checked", String(i.dataset.v === v))); redraw(); }
  document.addEventListener("pointerdown", (e) => { if (!node.contains(e.target)) shut(); });
  node.addEventListener("keydown", (e) => { if (e.key === "Escape") { shut(); b.focus(); } });
  window.addEventListener("beforeprint", () => { if (cur !== def) { saved = cur; cur = def; redraw(); } });
  window.addEventListener("afterprint", () => { if (saved) { cur = saved; saved = null; redraw(); } });
  return { node, get: () => cur, set: pick };
}

/** Segmented two-way toggle shown in a card's toolbar (the data-movement Sankey / node graph choice). */
export function segTool(structs, def, redraw) {
  let cur = def, saved = null;
  const bs = structs.map(([v, t]) => h("button", { type: "button", "data-v": v, "aria-pressed": String(v === cur), onClick: () => pick(v) }, t));
  const node = h("span", { class: "seg iv-seg", role: "group", "aria-label": "Structure" }, bs);
  function pick(v) { cur = v; bs.forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.v === v))); redraw(); }
  window.addEventListener("beforeprint", () => { if (cur !== def) { saved = cur; pick(def); } });
  window.addEventListener("afterprint", () => { if (saved) { pick(saved); saved = null; } });
  return { node, get: () => cur, set: pick };
}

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
