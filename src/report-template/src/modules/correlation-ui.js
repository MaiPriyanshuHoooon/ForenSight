import { el, clear, displayParts, fmtInstant, fmtN } from "./dom.js";
import { makeColumnsResizable } from "./resizable-table.js";

// Shared drawing helpers for the Correlation page. Every value from a fact reaches the DOM as text, never markup.

const NS = "http://www.w3.org/2000/svg";

/** Creates an SVG child; colour values go through `style` so CSS custom properties resolve (and flip for theme and print). */
export function add(parent, tag, attrs = {}, text) {
  const node = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null) continue;
    if ((k === "fill" || k === "stroke") && String(v).includes("var(")) node.style.setProperty(k, v);
    else node.setAttribute(k, v);
  }
  if (text != null) node.textContent = String(text);
  parent.appendChild(node);
  return node;
}

/** UI.md §1 fixed severity colours, as CSS variables so SVG follows the active theme and the print palette. */
export const SEV_VAR = { low: "var(--color-low-slate)", medium: "var(--color-warning-amber)", high: "var(--color-high-rose)", critical: "var(--color-critical-red)" };
export const TIER_RANK = { low: 0, medium: 1, high: 2, critical: 3 };
export const TIER_LABEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

/** Blue heat fill at `share` (0-1) of the glow-blue token; never a new colour. */
export const heat = (share) => `color-mix(in srgb, var(--color-glow-blue) ${Math.round(Math.max(0, Math.min(1, share)) * 100)}%, transparent)`;

export const reducedMotion = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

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
// loops, not Math.min(...xs): a spread of a Lab-sized array overflows the call stack
export const minOf = (xs, floor = Infinity) => { let m = floor; for (const x of xs) if (x < m) m = x; return m; };
export const maxOf = (xs, floor = -Infinity) => { let m = floor; for (const x of xs) if (x > m) m = x; return m; };
/** Whether a record's account passes the account filter; a record naming none is "Unattributed", as in Activity Day. */
export const onAccount = (account, filter) => filter === "all" || (account || "Unattributed") === filter;

// ---- time in the display zone -------------------------------------------------------------------

export const DAY = 864e5;
const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const WD = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const p2 = (n) => String(n).padStart(2, "0");

/** An instant moved onto the display zone's wall clock, so day/hour arithmetic is plain UTC maths on it. */
export function toLocal(ms) {
  return ms + displayParts(ms).offsetMinutes * 60000;
}
export const dayIndex = (lt) => Math.floor(lt / DAY);
export const hourOf = (lt) => Math.floor((((lt % DAY) + DAY) % DAY) / 36e5);
export const dayLabel = (d) => { const t = new Date(d * DAY); return `${p2(t.getUTCDate())} ${MON[t.getUTCMonth()]}`; };
export const dayLabelY = (d) => `${dayLabel(d)} ${new Date(d * DAY).getUTCFullYear()}`;
export const dayIso = (d) => new Date(d * DAY).toISOString().slice(0, 10);
export const isoDay = (s) => Math.floor(Date.parse(`${s}T00:00:00Z`) / DAY);
export const monthOf = (d) => MON[new Date(d * DAY).getUTCMonth()];
export const weekdayOf = (d) => new Date(d * DAY).getUTCDay();
/** Day under x on a [L, R] axis spanning days r0..r1; the right edge is the last day, not the day after. */
export const dayAtX = (x, L, R, r0, r1) => Math.max(r0, Math.min(r1, r0 + Math.floor(((x - L) / (R - L)) * (r1 - r0 + 1))));

/** From/To date inputs bounded to [minDay, maxDay]; `set(a, b)` gets the new range. */
export const dateRangeInputs = (minDay, maxDay, r0, r1, set) => [["From", r0, (d) => set(d, r1)], ["To", r1, (d) => set(r0, d)]].map(([label, value, pick]) =>
  el("label", { class: "inline-flex items-center gap-1.5" }, [label, el("input", { type: "date", class: "cor-input", min: dayIso(minDay), max: dayIso(maxDay), value: dayIso(value), onChange: (e) => { if (e.target.value) pick(isoDay(e.target.value)); } })]));

/** Short card stamp in the display zone: "19 Oct 21:08". */
export function shortWhen(ms) {
  if (ms == null) return "undated";
  const lt = toLocal(ms), t = new Date(lt);
  return `${p2(t.getUTCDate())} ${MON[t.getUTCMonth()]} ${p2(t.getUTCHours())}:${p2(t.getUTCMinutes())}`;
}

/** Full stamp, through the same formatter every table uses. */
export const fullWhen = (iso) => (iso ? fmtInstant(iso) : "no time recorded");

// ---- tooltip ------------------------------------------------------------------------------------

let tipEl = null;
/** Small solid panel (no backdrop blur: it moves with the pointer). `rows` are [label, text] pairs; empty values are skipped. */
export function showTip(e, title, rows, color, place) {
  if (!tipEl) {
    tipEl = el("div", { class: "cor-tip", role: "tooltip" });
    document.body.appendChild(tipEl);
  }
  clear(tipEl);
  const head = el("b", {}, title);
  if (color) head.style.color = color;
  tipEl.appendChild(head);
  for (const [k, v] of rows) if (v != null && v !== "") tipEl.appendChild(el("div", {}, [el("span", {}, k), el("code", {}, String(v))]));
  // inside an open modal dialog the tip must live in it (top layer), positioned against the dialog's box
  const host = [...document.querySelectorAll("dialog[open]")].at(-1) ?? document.body;
  if (tipEl.parentNode !== host) host.appendChild(tipEl);
  const off = host === document.body ? { left: 0, top: 0 } : host.getBoundingClientRect();
  tipEl.style.maxWidth = "";
  tipEl.style.display = "block";
  let x = Math.min(e.clientX + 14, innerWidth - tipEl.offsetWidth - 8);
  let y = e.clientY + 16 + tipEl.offsetHeight > innerHeight ? e.clientY - tipEl.offsetHeight - 10 : e.clientY + 16;
  if (place?.anchor) ({ x, y } = besideAnchor(place.anchor.getBoundingClientRect(), place.column?.getBoundingClientRect()));
  tipEl.style.left = `${Math.max(4, x) - off.left + (host.scrollLeft ?? 0)}px`;
  tipEl.style.top = `${Math.max(4, y) - off.top + (host.scrollTop ?? 0)}px`;
}
/** To the left of the anchor, never over what is right of the column; no room on the left: below (or above) it, inside the column. */
function besideAnchor(a, col) {
  const w = tipEl.offsetWidth, h = tipEl.offsetHeight, clampY = (y) => Math.max(4, Math.min(innerHeight - h - 4, y));
  if (a.left - w - 10 >= 4) return { x: a.left - w - 10, y: clampY(a.top - 8) };
  const left = col ? col.left : 4, right = col ? col.right : innerWidth - 4;
  if (w > right - left) { tipEl.style.maxWidth = `${right - left}px`; }
  const ww = tipEl.offsetWidth, hh = tipEl.offsetHeight, x = Math.max(left, Math.min(right - ww, a.left));
  return { x, y: a.bottom + 6 + hh <= innerHeight ? a.bottom + 6 : Math.max(4, a.top - hh - 6) };
}
export const hideTip = () => { if (tipEl) tipEl.style.display = "none"; };

/** Pointer hover wiring for an SVG/HTML node. */
export function hover(node, fn) {
  node.style.cursor = "pointer";
  node.addEventListener("mousemove", fn);
  node.addEventListener("mouseleave", hideTip);
}

/** Card heading in the report's widget language: small uppercase label, then a sentence. */
export function cardHead(title, sub) {
  return el("div", { class: "mb-3" }, [
    el("h2", { class: "text-[16px] font-semibold text-text-primary" }, title),
    sub ? el("p", { class: "text-[12px] text-text-muted mt-0.5" }, sub) : null,
  ]);
}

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

let overlay = null;
/** Large glass overlay (a native modal <dialog>: Esc, focus trap and focus return come from the platform). */
export function openOverlay(title, body, subtitle) {
  if (!overlay) {
    overlay = el("dialog", { class: "cor-overlay", "aria-labelledby": "cor-ov-title" });
    overlay.addEventListener("click", (e) => { if (e.target === overlay) overlay.close(); });
    document.body.appendChild(overlay);
  }
  const back = document.activeElement;
  clear(overlay);
  const close = el("button", { type: "button", class: "cor-x cor-glow", "aria-label": "Close", onClick: () => overlay.close() }, "✕");
  // the header (title, close, subtitle) stays put; only the body scrolls
  overlay.append(
    el("div", { class: "cor-ov-head" }, [
      el("div", { class: "flex items-center justify-between gap-3" }, [el("h2", { id: "cor-ov-title", class: "text-[18px] font-semibold text-text-primary" }, title), close]),
      subtitle ? el("p", { class: "text-[12px] text-text-muted mt-2" }, subtitle) : null,
    ]),
    el("div", { class: "cor-ov-body" }, body),
  );
  overlay.onclose = () => back?.focus?.();
  overlay.showModal();
  close.focus();
}
export const closeOverlay = () => { if (overlay?.open) overlay.close(); };
export const overlayOpen = () => !!overlay?.open;

/** Icon button with the expand/open glyph; `text` adds a visible label beside it. */
export function expandButton(label, onClick, text) {
  const b = el("button", { type: "button", class: `cor-expand cor-glow${text ? " cor-expand-text" : ""}`, "aria-label": text ? null : label, title: label, onClick });
  const s = add(b, "svg", { width: 14, height: 14, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
  add(s, "path", { d: "M15 3h6v6 M9 21H3v-6 M21 3l-7 7 M3 21l7-7" });
  if (text) b.appendChild(el("span", {}, text));
  return b;
}

/** A fixed-layout table with one <col> per column and drag-to-resize header handles (same recipe as facts-table.js). `widths` reuses a previous table's widths. */
export function resizableTable(cls, headRow, bodyRows, widths = null) {
  const sample = bodyRows.slice(0, 30);
  const w = widths ?? [...headRow.cells].map((th, i) => Math.min(420, Math.max(90, Math.max(th.textContent.length, ...sample.map((r) => (r.cells[i]?.textContent ?? "").length)) * 8 + 24)));
  const cols = w.map((x) => el("col", { style: `width:${x}px` }));
  const table = el("table", { class: cls, style: `table-layout:fixed;width:max(100%, ${w.reduce((a, b) => a + b, 0)}px)` }, [el("colgroup", {}, cols), el("thead", {}, headRow), el("tbody", {}, bodyRows)]);
  makeColumnsResizable(table, headRow, cols);
  table.colWidths = () => cols.map((c) => c.getBoundingClientRect().width); // rendered widths, so slack shares survive a redraw
  return table;
}

/** Pages table rows in place (rows outside the page get .page-hidden, which print reveals); returns the controls, or null for one page. */
export function pager(rows, scroller, perPage = 25) {
  const pages = Math.max(1, Math.ceil(rows.length / perPage));
  let page = 0;
  const label = el("span", { class: "text-[12px] text-text-muted tabular-nums", "aria-live": "polite" });
  const prev = el("button", { type: "button", class: "filter-chip", onClick: () => go(page - 1) }, "‹ Prev");
  const next = el("button", { type: "button", class: "filter-chip", onClick: () => go(page + 1) }, "Next ›");
  function go(p) {
    page = Math.max(0, Math.min(pages - 1, p));
    rows.forEach((r, i) => r.classList.toggle("page-hidden", Math.floor(i / perPage) !== page));
    label.textContent = `Page ${page + 1} of ${pages} · ${fmtN(rows.length)} rows`;
    prev.disabled = page === 0;
    next.disabled = page === pages - 1;
    if (scroller) scroller.scrollTop = 0;
  }
  go(0);
  return pages > 1 ? el("div", { class: "no-print flex items-center gap-2 pt-2 shrink-0" }, [prev, label, next]) : null;
}

/** Calls zoomBy(factor, clientX, clientY) for a trackpad pinch (wheel + ctrlKey) or a two-finger touch pinch; a plain wheel scrolls. */
export function onPinch(node, zoomBy, { touch = true } = {}) {
  node.addEventListener("wheel", (e) => {
    if (!e.ctrlKey) return;
    e.preventDefault();
    zoomBy(Math.min(1.5, Math.max(0.67, Math.exp(-e.deltaY * 0.01))), e.clientX, e.clientY); // capped so a mouse ctrl+wheel notch is one step
  }, { passive: false });
  if (!touch) return;
  let d0 = 0;
  const dist = (t) => Math.hypot(t[0].clientX - t[1].clientX, t[0].clientY - t[1].clientY);
  node.addEventListener("touchstart", (e) => { d0 = e.touches.length === 2 ? dist(e.touches) : 0; }, { passive: true });
  node.addEventListener("touchmove", (e) => {
    if (e.touches.length !== 2 || !d0) return;
    e.preventDefault();
    const d = dist(e.touches);
    zoomBy(d / d0, (e.touches[0].clientX + e.touches[1].clientX) / 2, (e.touches[0].clientY + e.touches[1].clientY) / 2);
    d0 = d;
  }, { passive: false });
  node.addEventListener("touchend", () => { d0 = 0; });
}

/** Zoom, pinch and drag-pan for an SVG inside a scrolling wrapper; the SVG carries data-w/data-h and a viewBox. */
export function zoomable(wrap, svg, { min = 0.3, max = 4 } = {}) {
  let z = 1, fit = 1;
  const apply = () => { svg.setAttribute("width", +svg.dataset.w * z); svg.setAttribute("height", +svg.dataset.h * z); };
  const zoomAt = (f, cx, cy) => {
    const r = wrap.getBoundingClientRect(), sx = cx == null ? r.width / 2 : cx - r.left, sy = cy == null ? r.height / 2 : cy - r.top;
    const px = (wrap.scrollLeft + sx) / z, py = (wrap.scrollTop + sy) / z;
    z = Math.max(min, Math.min(max, z * f));
    apply();
    wrap.scrollLeft = px * z - sx;
    wrap.scrollTop = py * z - sy;
  };
  onPinch(wrap, zoomAt);
  let pan = null;
  wrap.addEventListener("pointerdown", (e) => {
    if (e.button !== 0 || e.target.closest?.("[data-opens-step]")) return;
    pan = { x: e.clientX, y: e.clientY, l: wrap.scrollLeft, t: wrap.scrollTop };
    wrap.setPointerCapture?.(e.pointerId);
    wrap.classList.add("cor-panning");
  });
  wrap.addEventListener("pointermove", (e) => { if (pan) { wrap.scrollLeft = pan.l - (e.clientX - pan.x); wrap.scrollTop = pan.t - (e.clientY - pan.y); } });
  const end = () => { pan = null; wrap.classList.remove("cor-panning"); };
  wrap.addEventListener("pointerup", end);
  wrap.addEventListener("pointercancel", end);
  return {
    // fits only when the drawing overflows (never enlarges past maxZoom)
    refit(maxZoom = 1) {
      const cw = wrap.clientWidth - 4, ch = wrap.clientHeight - 4;
      fit = cw > 0 && ch > 0 ? Math.min(maxZoom, cw / +svg.dataset.w, ch / +svg.dataset.h) : 1;
      z = fit;
      apply();
      wrap.scrollTo(0, 0);
    },
    zoom: (f) => zoomAt(f),
    reset() { z = fit; apply(); wrap.scrollTo(0, 0); },
    // sets the zoom (and the zoom reset returns to) without moving the scroll
    set(zoom, fitZoom = fit) { z = zoom; fit = fitZoom; apply(); },
    level: () => z,
  };
}
