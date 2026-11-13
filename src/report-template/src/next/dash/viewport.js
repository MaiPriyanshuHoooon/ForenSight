// A pan/zoom SVG viewport with draggable nodes that stay where dropped. Wheel zooms with Ctrl or Cmd (plain wheel scrolls the page); drag the background to pan.
import { sv } from "../shell/icons.js";

export function viewport(W, H) {
  const root = sv("g");
  const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, style: "touch-action:none;cursor:grab;user-select:none" }, [root]);
  let k = 1, tx = 0, ty = 0, pan = null;
  const apply = () => root.setAttribute("transform", `translate(${tx.toFixed(1)} ${ty.toFixed(1)}) scale(${k.toFixed(3)})`);
  const pt = (e) => { const r = svg.getBoundingClientRect(); return [((e.clientX - r.left) / r.width) * W, ((e.clientY - r.top) / r.height) * H]; };
  const zoomAt = (f, cx, cy) => { const nk = Math.max(0.3, Math.min(6, k * f)); tx = cx - ((cx - tx) * nk) / k; ty = cy - ((cy - ty) * nk) / k; k = nk; apply(); };
  svg.addEventListener("wheel", (e) => { if (!(e.ctrlKey || e.metaKey)) return; e.preventDefault(); const [x, y] = pt(e); zoomAt(e.deltaY < 0 ? 1.15 : 1 / 1.15, x, y); }, { passive: false });
  svg.addEventListener("pointerdown", (e) => { if (e.target.closest("[data-node]")) return; pan = { x: e.clientX, y: e.clientY, tx, ty }; svg.setPointerCapture(e.pointerId); svg.style.cursor = "grabbing"; });
  svg.addEventListener("pointermove", (e) => { if (!pan) return; const r = svg.getBoundingClientRect(); tx = pan.tx + ((e.clientX - pan.x) / r.width) * W; ty = pan.ty + ((e.clientY - pan.y) / r.height) * H; apply(); });
  svg.addEventListener("pointerup", () => { pan = null; svg.style.cursor = "grab"; });
  return {
    svg, root,
    zoom: (f) => zoomAt(f, W / 2, H / 2),
    reset() { k = 1; tx = ty = 0; apply(); },
    // pointer position in content coordinates, so a dragged node follows the cursor at any zoom
    local(e) { const [x, y] = pt(e); return [(x - tx) / k, (y - ty) / k]; },
  };
}

/** Makes a node draggable; a press that never moved is a click. onMove(x, y) gets content coordinates. */
export function dragNode(g, vp, getPos, onMove, onClick) {
  let drag = null, moved = false;
  g.setAttribute("data-node", "");
  g.addEventListener("pointerdown", (e) => { const [x, y] = vp.local(e), p = getPos(); drag = { dx: p.x - x, dy: p.y - y, sx: e.clientX, sy: e.clientY }; moved = false; g.setPointerCapture(e.pointerId); e.stopPropagation(); });
  g.addEventListener("pointermove", (e) => { if (!drag) return; if (Math.abs(e.clientX - drag.sx) + Math.abs(e.clientY - drag.sy) > 3) moved = true; if (!moved) return; const [x, y] = vp.local(e); onMove(x + drag.dx, y + drag.dy); });
  g.addEventListener("pointerup", () => { const was = moved; drag = null; if (!was) onClick?.(); });
  g.addEventListener("keydown", (e) => { if (e.key === "Enter") onClick?.(); });
}
