// Shared virtualisation helper for alternate views. Fixed row height by default; pass opts.estimate for variable heights (measured after render, scroll position kept).
/**
 * virtualList(container, items, renderItem, opts) -> { setItems(items), refresh(), scrollToIndex(i, align?), scroller, dispose() }
 *   container   an empty element with a bounded height (this helper makes it the scroller)
 *   renderItem  (item, index) -> Node   built only for rows near the viewport; build with el()/textContent, never innerHTML
 *   opts        { rowHeight = 56, estimate?: (item, index) => px (switches to variable-height mode), overscan = 600 (px) }
 */
export function virtualList(container, items, renderItem, opts = {}) {
  const rowHeight = opts.rowHeight ?? 56, estimate = opts.estimate, overscan = opts.overscan ?? 600;
  const inner = document.createElement("div");
  inner.style.cssText = "position:relative;overflow-anchor:none";
  container.style.overflowY = "auto";
  container.replaceChildren(inner);
  let list = items, heights, offs, nodes = new Map(), raf = 0, dead = false;

  const reset = () => {
    const n = list.length;
    heights = new Float64Array(n);
    for (let i = 0; i < n; i++) heights[i] = estimate ? estimate(list[i], i) : rowHeight;
    offs = new Float64Array(n + 1);
    for (let i = 0; i < n; i++) offs[i + 1] = offs[i] + heights[i];
  };
  const reoffs = () => { for (let i = 0; i < heights.length; i++) offs[i + 1] = offs[i] + heights[i]; };
  const indexAt = (y) => { let lo = 0, hi = Math.max(0, list.length - 1); while (lo < hi) { const m = (lo + hi + 1) >> 1; if (offs[m] <= y) lo = m; else hi = m - 1; } return lo; };

  function draw(depth = 0) {
    if (dead) return;
    const n = list.length, top = container.scrollTop, h = container.clientHeight || 600;
    const s = indexAt(Math.max(0, top - overscan)), e = Math.min(n, indexAt(top + h + overscan) + 1);
    const next = new Map(), out = [];
    for (let i = s; i < e; i++) { const node = nodes.get(i) ?? renderItem(list[i], i); next.set(i, node); out.push(node); }
    nodes = next;
    inner.replaceChildren(...out);
    inner.style.paddingTop = `${offs[s]}px`;
    inner.style.paddingBottom = `${offs[n] - offs[e]}px`;
    if (!estimate) return;
    const a = indexAt(top), before = offs[a];
    let changed = false;
    for (let i = s; i < e; i++) { const hh = nodes.get(i).offsetHeight; if (hh > 0 && Math.abs(hh - heights[i]) > 0.5) { heights[i] = hh; changed = true; } }
    if (!changed) return;
    reoffs();
    container.scrollTop = top + (offs[a] - before);
    if (depth < 4) draw(depth + 1);
  }
  const schedule = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; draw(); }); };
  container.addEventListener("scroll", schedule, { passive: true });
  reset(); draw();
  return {
    scroller: container,
    setItems(next) { list = next; nodes = new Map(); reset(); container.scrollTop = 0; draw(); },
    refresh() { nodes = new Map(); draw(); },
    scrollToIndex(i, align = "start") { container.scrollTop = offs[i] - (align === "center" ? container.clientHeight / 2 : 0); draw(); },
    dispose() { dead = true; container.removeEventListener("scroll", schedule); inner.remove(); },
  };
}
