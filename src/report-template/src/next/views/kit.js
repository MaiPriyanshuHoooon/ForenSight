// Shared archetype plumbing: card shell with viz tools, record opening, theme-reactive redraw.
import "./archetypes.css";
import { el, vizTools, seg, chip } from "./ui.js";
import { openRecord } from "./drawer.js";

export const opener = (app) => (fact, siblings, extra) => openRecord(app, fact, { siblings: siblings ?? [fact], ...(extra ?? {}) });
export const onTheme = (fn) => { window.addEventListener("fs-theme", fn); return () => window.removeEventListener("fs-theme", fn); };
export const basename = (p) => String(p ?? "").replace(/[\\/]+$/, "").split(/[\\/]/).pop() || String(p ?? "");
export const dirname = (p) => { const s = String(p ?? ""); const i = Math.max(s.lastIndexOf("/"), s.lastIndexOf("\\")); return i > 0 ? s.slice(0, i) : ""; };
export const USER_PATH = /^\/Users\/|^\/home\/|^\/private\/tmp|^\/tmp\/|^\/var\/tmp|^[A-Za-z]:\\Users\\/i;

/** Card with title, subtitle, optional viz tools; returns {card, body}. */
export function card({ title, sub, tools, cls = "" }) {
  const body = el("div", { class: "vw-card-b" });
  const card = el("section", { class: `vw-card ${cls}` }, [el("div", { class: "vw-card-h" }, [el("div", {}, [title ? el("h3", {}, title) : null, sub ? el("div", { class: "sub" }, sub) : null]), tools ?? null]), body]);
  return { card, body };
}
export const toolsFor = (target, handlers) => vizTools({ ...handlers, expandTarget: target });

/** Pan + zoom for an SVG layer: wheel/pinch zoom, drag-pan, zoom buttons; returns {zoomIn, zoomOut, reset, get}. */
export function panZoom(svgEl, layer, { min = 0.25, max = 8, onChange } = {}) {
  const t = { k: 1, x: 0, y: 0 };
  const apply = () => { layer.setAttribute("transform", `translate(${t.x} ${t.y}) scale(${t.k})`); onChange?.(t); };
  const zoomAt = (f, cx, cy) => { const k = Math.min(max, Math.max(min, t.k * f)); const r = k / t.k; t.x = cx - (cx - t.x) * r; t.y = cy - (cy - t.y) * r; t.k = k; apply(); };
  const center = () => { const b = svgEl.getBoundingClientRect(); return [b.width / 2, b.height / 2]; };
  svgEl.addEventListener("wheel", (e) => { e.preventDefault(); const b = svgEl.getBoundingClientRect(); zoomAt(Math.exp(-e.deltaY * 0.0015), e.clientX - b.left, e.clientY - b.top); }, { passive: false });
  let drag = null;
  svgEl.addEventListener("pointerdown", (e) => { if (e.target.closest("[data-node]")) return; drag = { x: e.clientX - t.x, y: e.clientY - t.y }; svgEl.setPointerCapture(e.pointerId); svgEl.style.cursor = "grabbing"; });
  svgEl.addEventListener("pointermove", (e) => { if (!drag) return; t.x = e.clientX - drag.x; t.y = e.clientY - drag.y; apply(); });
  const end = () => { drag = null; svgEl.style.cursor = ""; };
  svgEl.addEventListener("pointerup", end); svgEl.addEventListener("pointercancel", end);
  return {
    zoomIn: () => zoomAt(1.35, ...center()), zoomOut: () => zoomAt(1 / 1.35, ...center()),
    reset: () => { t.k = 1; t.x = 0; t.y = 0; apply(); }, get: () => t, set: (k, x, y) => { t.k = k; t.x = x; t.y = y; apply(); },
  };
}
export { seg, chip, el };
