// Picture zoom: click-to-open lightbox with wheel / pinch / button zoom, drag to pan, reset, Esc to close; the match region stays drawn on the picture.
import { el, icon, previewEl, thumbSrc } from "./ui.js";

let open = null;
const MIN = 1, MAX = 8;

/** Opens the picture of a preview-carrying Fields object; `note` is the matched value / caption line. No-op when the fact has no picture. */
export function zoomImage(F, { title = "Picture", note = "", action = null } = {}) {
  if (!thumbSrc(F) || open) return;
  const opener = document.activeElement, t = { k: 1, x: 0, y: 0 };
  const pv = previewEl(F), hasRegion = !!pv?.querySelector(".vw-region");
  if (!pv) return;
  const layer = el("div", { class: "vw-lb-layer" }, [pv]);
  const stage = el("div", { class: "vw-lb-stage" }, [layer]);
  const level = el("span", { class: "vw-lb-level", "aria-live": "polite" }, "100%");
  const apply = () => { layer.style.transform = `translate(${t.x}px, ${t.y}px) scale(${t.k})`; level.textContent = `${Math.round(t.k * 100)}%`; stage.classList.toggle("zoomed", t.k > 1); };
  const clamp = () => { const r = stage.getBoundingClientRect(), lw = pv.offsetWidth * t.k, lh = pv.offsetHeight * t.k, mx = Math.max(0, (lw - r.width) / 2 + 80), my = Math.max(0, (lh - r.height) / 2 + 80); t.x = Math.min(mx, Math.max(-mx, t.x)); t.y = Math.min(my, Math.max(-my, t.y)); };
  // zoom about a point given relative to the stage centre, so the pixel under the pointer stays put
  const zoomAt = (f, qx = 0, qy = 0) => { const k = Math.min(MAX, Math.max(MIN, t.k * f)), r = k / t.k; t.x = qx - (qx - t.x) * r; t.y = qy - (qy - t.y) * r; t.k = k; if (k === 1) { t.x = 0; t.y = 0; } clamp(); apply(); };
  const reset = () => { t.k = 1; t.x = 0; t.y = 0; apply(); };
  const rel = (e) => { const r = stage.getBoundingClientRect(); return [e.clientX - r.left - r.width / 2, e.clientY - r.top - r.height / 2]; };

  stage.addEventListener("wheel", (e) => { e.preventDefault(); zoomAt(Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0018)), ...rel(e)); }, { passive: false });
  const ptrs = new Map(); let pinch = 0, moved = false;
  stage.addEventListener("pointerdown", (e) => { ptrs.set(e.pointerId, e); moved = false; stage.setPointerCapture(e.pointerId); if (ptrs.size === 2) { const [a, b] = [...ptrs.values()]; pinch = Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY); } });
  stage.addEventListener("pointermove", (e) => {
    const prev = ptrs.get(e.pointerId); if (!prev) return;
    if (ptrs.size === 2) {
      ptrs.set(e.pointerId, e); const [a, b] = [...ptrs.values()], d = Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY);
      if (pinch) zoomAt(d / pinch, ...rel({ clientX: (a.clientX + b.clientX) / 2, clientY: (a.clientY + b.clientY) / 2 })); pinch = d; moved = true; return;
    }
    const dx = e.clientX - prev.clientX, dy = e.clientY - prev.clientY; ptrs.set(e.pointerId, e);
    if (Math.abs(dx) + Math.abs(dy) > 0) moved = true;
    if (t.k > 1) { t.x += dx; t.y += dy; clamp(); apply(); }
  });
  const up = (e) => { ptrs.delete(e.pointerId); pinch = 0; };
  stage.addEventListener("pointerup", (e) => { up(e); if (!moved && e.target === stage) close(); }); stage.addEventListener("pointercancel", up);
  stage.addEventListener("dblclick", (e) => { if (t.k > 1) reset(); else zoomAt(2.5, ...rel(e)); });

  const mk = (ico, label, fn) => el("button", { type: "button", "aria-label": label, title: label, onClick: fn }, [icon(ico)]);
  const closeBtn = mk("close", "Close picture", () => close());
  const tools = el("div", { class: "vw-viztools" }, [...(action ? [el("button", { type: "button", class: "vw-btn vw-lb-act", onClick: () => { close(); action.onClick(); } }, action.label)] : []), mk("plus", "Zoom in", () => zoomAt(1.5)), mk("minus", "Zoom out", () => zoomAt(1 / 1.5)), mk("reset", "Reset zoom", reset), closeBtn]);
  const cap = el("div", { class: "vw-lb-cap" }, [el("b", {}, title), note ? el("span", {}, note) : null, el("span", { class: "dim" }, hasRegion ? "The matched value is outlined on the picture." : "Where the value sits in the picture was not recorded for this match."), level]);
  const root = el("div", { class: "vw-lb", role: "dialog", "aria-modal": "true", "aria-label": `${title}, zoomable picture` }, [el("div", { class: "vw-lb-bar" }, [cap, tools]), stage, el("div", { class: "vw-lb-hint" }, "Scroll or pinch to zoom, drag to move, double-click to toggle, Esc to close")]);
  const esc = (e) => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); } else if ((e.key === "+" || e.key === "=")) zoomAt(1.5); else if (e.key === "-") zoomAt(1 / 1.5); else if (e.key === "0") reset(); };
  function close() { window.removeEventListener("keydown", esc, true); root.remove(); open = null; opener?.focus?.({ preventScroll: true }); }
  window.addEventListener("keydown", esc, true); // capture: Esc closes the picture only, never the drawer beneath it
  document.body.appendChild(root); open = { close };
  closeBtn.focus({ preventScroll: true });
}

/** Round zoom button laid over a picture; stops the click so a tile or drawer under it does not also react. */
export function zoomButton(F, opts) {
  const b = el("button", { type: "button", class: "vw-zoombtn", "aria-label": "Zoom in on the picture", title: "Zoom in on the picture" }, [icon("expand", 14)]);
  b.addEventListener("click", (e) => { e.stopPropagation(); e.preventDefault(); zoomImage(F, typeof opts === "function" ? opts() : opts); });
  return b;
}
