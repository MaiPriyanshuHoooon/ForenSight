// Shared view helpers: SVG icons, severity pill, segmented control, viz tools, tooltip. No innerHTML anywhere.
import { el } from "../../modules/dom.js";
import { severityTier } from "../../modules/theme.js";
import { bindPick } from "../shell/pick.js";

export { el };
const NS = "http://www.w3.org/2000/svg";
const ICONS = {
  search: "M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16zM21 21l-4.3-4.3",
  close: "M6 6l12 12M18 6L6 18",
  plus: "M12 5v14M5 12h14",
  minus: "M5 12h14",
  reset: "M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5",
  expand: "M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7",
  chevR: "M9 6l6 6-6 6",
  chevL: "M15 6l-6 6 6 6",
  chevD: "M6 9l6 6 6-6",
  up: "M12 19V5M5 12l7-7 7 7",
  down: "M12 5v14M19 12l-7 7-7-7",
  filter: "M3 5h18l-7 8v6l-4 2v-8z",
  download: "M12 3v12m0 0l-4-4m4 4l4-4M4 21h16",
  lock: "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z",
  target: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 12h.01",
  folder: "M3 6h6l2 2h10v11H3z",
  file: "M6 3h8l5 5v13H6zM14 3v5h5",
  warn: "M12 3l10 18H2zM12 10v5M12 18h.01",
  table: "M3 5h18v14H3zM3 10h18M9 5v14",
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  prev: "M15 18l-6-6 6-6",
};
export function icon(name, size = 15) {
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("width", size); s.setAttribute("height", size);
  s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor"); s.setAttribute("stroke-width", "1.8");
  s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round"); s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(NS, "path"); p.setAttribute("d", ICONS[name] ?? ICONS.file); s.appendChild(p);
  return s;
}
export function svg(tag, attrs = {}, children = []) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v != null) n.setAttribute(k, v);
  for (const c of [].concat(children)) if (c != null) n.appendChild(typeof c === "string" ? document.createTextNode(c) : c);
  return n;
}

const LABEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
/** Severity pill for a tier; Critical splits into encryption (solid, lock) and live indicator (outlined, target). */
export function sevPill(tierOrFact) {
  const fact = typeof tierOrFact === "object" ? tierOrFact : null;
  const tier = fact ? severityTier(fact) : tierOrFact;
  const cls = ["vw-sev", tier];
  let ico = null, text = LABEL[tier] ?? "Low";
  if (fact?.Severity === "CriticalFde") { cls.push("fde"); ico = icon("lock", 12); text = "Critical · Encryption"; }
  else if (fact?.Severity === "CriticalIoc") { cls.push("ioc"); ico = icon("target", 12); text = "Critical · Live Indicator"; }
  return el("span", { class: cls.join(" ") }, [ico, text]);
}
/** Preview keys (Thumbnail*, snippetMatch*, matchRegion) are drawn as images/marks, never listed as fields or columns; exports keep them. */
export const PREVIEW_KEY = /^(Thumbnail|snippetMatch|matchRegion$)/;
/** Image source for a hit's preview: inline base64 first, else the thumbs/ file beside the report. Any other value is never used as a src, so a report issues no request outside its folder. */
export const thumbSrc = (F) => (F?.ThumbnailBase64 && F.ThumbnailMime ? `data:${F.ThumbnailMime};base64,${F.ThumbnailBase64}` : typeof F?.ThumbnailFile === "string" && /^thumbs\/[A-Za-z0-9._-]+$/.test(F.ThumbnailFile) ? `./${F.ThumbnailFile}` : null);
/** Link to a recovered file in the carved/ folder beside the report; null for any other value. */
export const carvedHref = (F) => { const p = String(F?.relative_path ?? "").replace(/\\/g, "/"); return /^carved\/[A-Za-z0-9._-]+$/.test(p) ? `./${p}` : null; };
/** matchRegion "x,y,w,h;..." in source px -> fractions of the source size; [] unless both source dimensions are known. */
function regions(F) {
  const W = Number(F?.ThumbnailSourceWidth), H = Number(F?.ThumbnailSourceHeight);
  if (!F?.matchRegion || !(W > 0) || !(H > 0)) return [];
  return String(F.matchRegion).split(";").map((r) => r.split(",").map(Number)).filter((a) => a.length === 4 && a.every(Number.isFinite)).map(([x, y, w, h]) => ({ x: x / W, y: y / H, w: w / W, h: h / H }));
}
/** Preview image box (aspect from the source size) with the match region drawn on it; null when the hit has no preview. onFail runs once if the file will not load. */
export function previewEl(F, { sheet = false, onFail } = {}) {
  const src = thumbSrc(F); if (!src) return null;
  const W = Number(F.ThumbnailSourceWidth), H = Number(F.ThumbnailSourceHeight);
  const img = el("img", { class: "vw-pvimg", src, alt: "Preview of the file", loading: "lazy", draggable: "false" });
  const box = el("span", { class: `vw-pv${sheet ? " sheet" : ""}`, style: `--ar:${W > 0 && H > 0 ? W / H : 1}` }, [img, ...regions(F).map((r) => el("span", { class: "vw-region", style: `left:${r.x * 100}%;top:${r.y * 100}%;width:${r.w * 100}%;height:${r.h * 100}%` }))]);
  img.addEventListener("load", () => { if (!(W > 0 && H > 0) && img.naturalHeight) box.style.setProperty("--ar", img.naturalWidth / img.naturalHeight); });
  img.addEventListener("error", () => { box.remove(); onFail?.(); }, { once: true });
  return box;
}
/** True only when an analyzer scored the fact (a collector never sets Severity). */
export const isScored = (f) => f?.Severity != null;

/** Segmented control; items [{key,label,n}]; returns {node,set(key)}. */
export function seg(items, value, onChange, aria = "View") {
  const btns = items.map((it) => {
    const b = el("button", { type: "button", "aria-pressed": String(it.key === value) }, [it.label, it.n != null ? el("span", { class: "n" }, String(it.n)) : null]);
    b.addEventListener("click", () => { set(it.key); onChange(it.key); });
    return [it.key, b];
  });
  const node = el("div", { class: "vw-seg", role: "group", "aria-label": aria }, btns.map(([, b]) => b));
  function set(k) { btns.forEach(([key, b]) => b.setAttribute("aria-pressed", String(key === k))); }
  return { node, set };
}
export function chip(label, pressed, onClick, n) {
  const b = el("button", { type: "button", class: "vw-chip", "aria-pressed": String(!!pressed) }, [label, n != null ? el("span", { class: "n" }, String(n)) : null]);
  b.addEventListener("click", () => { const on = b.getAttribute("aria-pressed") !== "true"; b.setAttribute("aria-pressed", String(on)); onClick(on); });
  return b;
}
/** Set-group chip: plain click selects only it, shift/meta-click multi-selects. */
export const pickChip = (label, set, value, onChange, n, all) => bindPick(chip(label, set.has(value), () => {}, n), set, value, onChange, all);
export function btn(label, ico, onClick, cls = "") {
  const b = el("button", { type: "button", class: `vw-btn ${cls}` }, [ico ? icon(ico) : null, label]);
  b.addEventListener("click", onClick);
  return b;
}

/** Zoom in / out / reset / expand cluster; handlers optional. */
export function vizTools({ zoomIn, zoomOut, reset, expandTarget }) {
  const mk = (ico, label, fn) => { const b = el("button", { type: "button", "aria-label": label, title: label }, [icon(ico)]); b.addEventListener("click", fn); return b; };
  const kids = [];
  if (zoomIn) kids.push(mk("plus", "Zoom In", zoomIn));
  if (zoomOut) kids.push(mk("minus", "Zoom Out", zoomOut));
  if (reset) kids.push(mk("reset", "Reset View", reset));
  if (expandTarget) {
    let home = null, scrim = null;
    const esc = (e) => { if (e.key === "Escape") toggle(false); };
    const toggle = (on) => {
      if (on === !!home) return;
      expandTarget.classList.toggle("vw-expanded", on); // the card moves to body so no ancestor stacking context can put the scrim over it
      if (on) { home = document.createComment("viz"); expandTarget.replaceWith(home); scrim = el("div", { class: "vw-xscrim", onClick: () => toggle(false) }); document.body.append(scrim, expandTarget); document.addEventListener("keydown", esc); }
      else { scrim.remove(); home.replaceWith(expandTarget); home = scrim = null; document.removeEventListener("keydown", esc); }
      b.replaceChildren(icon(on ? "close" : "expand")); b.setAttribute("aria-label", on ? "Close Expanded View" : "Expand"); b.setAttribute("aria-pressed", String(on));
      requestAnimationFrame(() => window.dispatchEvent(new Event("resize")));
    };
    const b = mk("expand", "Expand", () => toggle(!home));
    kids.push(b);
  }
  return el("div", { class: "vw-viztools" }, kids);
}

// One shared tooltip following the pointer; content built from DOM nodes.
let tipNode = null;
function tipEl() { return (tipNode ??= document.body.appendChild(el("div", { class: "vw-tip", role: "tooltip", hidden: "" }))); }
export function tipShow(content, x, y) {
  const t = tipEl(); t.replaceChildren(...[].concat(content).map((c) => (typeof c === "string" ? document.createTextNode(c) : c)));
  t.hidden = false; const r = t.getBoundingClientRect();
  t.style.left = Math.max(8, Math.min(x + 16, innerWidth - r.width - 8)) + "px";
  t.style.top = (y + 18 + r.height > innerHeight ? Math.max(8, y - r.height - 12) : y + 18) + "px";
}
export function tipHide() { if (tipNode) tipNode.hidden = true; }
/** Wire hover + focus tooltips on a node; `fn()` returns content. */
export function tipBind(node, fn) {
  node.addEventListener("pointermove", (e) => tipShow(fn(), e.clientX, e.clientY));
  node.addEventListener("pointerleave", tipHide);
  node.addEventListener("focus", () => { const r = node.getBoundingClientRect(); tipShow(fn(), r.left, r.bottom - 10); });
  node.addEventListener("blur", tipHide);
}
export const tipLine = (k, v) => el("div", { class: "tl" }, [el("span", {}, k), el("b", {}, String(v ?? "—"))]);

/** Reads a CSS variable off the document root so chart colours follow the active theme. */
export const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();

export const toMs = (v) => { const t = typeof v === "string" ? Date.parse(v) : NaN; return Number.isNaN(t) ? null : t; };
export const fieldOf = (f, ...keys) => { for (const k of keys) { const v = f.Fields?.[k]; if (v != null && v !== "") return v; } return null; };
export function fmtBytes(n) {
  n = Number(n); if (!Number.isFinite(n)) return null;
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${n >= 100 || i === 0 ? Math.round(n) : n.toFixed(1)} ${u[i]}`;
}
export function downloadBlob(name, text, mime) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.body.appendChild(el("a", { href: url, download: name }));
  a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 0);
}
