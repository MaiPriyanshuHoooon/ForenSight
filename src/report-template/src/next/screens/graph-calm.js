// Shared force-graph calm: lay out invisibly, then freeze every node, so a click or a drag never re-heats the simulation.
export const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

/** Call on a new ForceGraph after its forces are set and BEFORE the first graphData(). settle() runs after every layout.
 *  live: a drag thaws the other nodes for a gentle, bounded spring (neighbours follow, the rest barely move), then everything freezes again where it ends up. */
export function calm(G, { warmup = 280, settle, live = false } = {}) {
  G.warmupTicks(warmup).cooldownTicks(0);
  const nodes = () => G.graphData().nodes;
  let hot = false, dragging = false, baseCharge = null, baseLink = null, baseCenter = null;
  // author-fixed nodes (fx already set) are never touched; the rest are frozen where the layout left them
  const lock = () => nodes().forEach((n) => { if (n.fx == null) { n.fx = n.x; n.__auto = true; } if (n.fy == null) n.fy = n.y; n.vx = n.vy = 0; });
  const cool = () => { hot = false; if (baseCenter) { G.d3Force("center", baseCenter); baseCenter = null; } if (baseLink != null) { G.d3Force("link")?.strength(baseLink); baseLink = null; } nodes().forEach((m) => { m.__w = undefined; }); if (baseCharge != null) { G.d3Force("charge")?.strength(baseCharge); baseCharge = null; } G.d3VelocityDecay(0.4).d3AlphaDecay(0.0228).cooldownTime(15000); };
  G.onEngineStop(() => { lock(); G.cooldownTicks(0); if (hot) cool(); settle?.(); });
  if (live && !reduced()) {
    // hop weight per node (m.__w, also read by the spacing force) from the dragged one: 1 neighbours, 0.2 second hop, 0 frozen; applied to velocity every tick
    const hopForce = () => nodes().forEach((m) => { const k = m.__w; if (k !== undefined && k < 1) { m.vx = m.vx * k + (m.__x0 - m.x) * 0.1; m.vy = m.vy * k + (m.__y0 - m.y) * 0.1; } });
    hopForce.initialize = () => {};
    G.d3Force("hop", hopForce);
    const hops = (n) => {
      const adj = new Map();
      G.graphData().links.forEach((l) => { const a = l.source, b = l.target; (adj.get(a) ?? adj.set(a, []).get(a)).push(b); (adj.get(b) ?? adj.set(b, []).get(b)).push(a); });
      const d = new Map([[n, 0]]); let fr = [n];
      for (let h = 1; h <= 2; h++) { const nx = []; fr.forEach((u) => (adj.get(u) ?? []).forEach((v) => { if (!d.has(v)) { d.set(v, h); nx.push(v); } })); fr = nx; }
      return d;
    };
    G.onNodeDrag((n) => {
      if (!dragging) {
        dragging = true; if (hot) { lock(); cool(); } hot = true; // a re-drag inside the 1.5 s tail refreezes the earlier thaw and restores the base forces first
        const d = hops(n); nodes().forEach((m) => { m.__w = undefined; });
        // only the dragged node's two-hop neighbourhood thaws; everything else stays pinned, so unconnected nodes never move
        nodes().forEach((m) => { const h = d.get(m); if (m !== n && h && m.__auto) { m.fx = m.fy = undefined; m.__auto = false; m.__w = h === 1 ? 1 : 0.2; m.__x0 = m.x; m.__y0 = m.y; } });
        // link strength by the hop of each link's far end: hop-1 links get a stiff 0.8 so neighbours follow, hop-1 to hop-2 links a quarter of that
        const lk = G.d3Force("link"), hop = (e) => d.get(e);
        if (lk) { baseLink = lk.strength(); const b = 0.8; lk.strength((l) => Math.max(hop(l.source) ?? 0, hop(l.target) ?? 0) >= 2 ? b * 0.25 : b); }
        // the centering force shifts every free node by the centroid change, which dragged unrelated hop nodes along; off for the drag
        baseCenter = G.d3Force("center"); G.d3Force("center", null);
        const ch = G.d3Force("charge"); if (ch) { const f = baseCharge = ch.strength(); ch.strength((m, i, a) => f(m, i, a) * 0.3); }
        G.cooldownTicks(Infinity).cooldownTime(Infinity).d3VelocityDecay(0.55).d3AlphaDecay(0.0228);
      }
    });
    // drop: pin the dragged node (force-graph holds alphaTarget at 0.3 while dragging and 0 on release), fast alpha decay: it eases to rest in about 1 s, hard stop at 1.5 s, then onEngineStop freezes everything
    G.onNodeDragEnd((n) => { dragging = false; n.fx = n.x; n.fy = n.y; n.__auto = true; G.d3AlphaDecay(0.09).d3VelocityDecay(0.8).cooldownTicks(Infinity).cooldownTime(1500); });
  }
  return {
    get hot() { return hot; },
    // force-graph repaints only on events when idle; this asks for one frame (hover and selection changes)
    redraw: () => G.zoom(G.zoom()),
    // an explicit action only: free every frozen node, let the layout relax once, freeze again
    relayout(prep) { nodes().forEach((n) => { if (n.__auto) { n.fx = n.fy = undefined; n.__auto = false; } }); prep?.(); G.cooldownTicks(160).d3ReheatSimulation(); },
  };
}

/** Steady dash offset for a flowing edge, in canvas units per second; 0 under reduced motion. */
export const flowOffset = (speed = 14) => (reduced() ? 0 : -((performance.now() / 1000) * speed));

const phases = new WeakMap();
/** Distance travelled along one link, added up frame by frame, so an arrow keeps its place while the link changes length. */
function phaseOf(link, rate) {
  const now = performance.now() / 1000, p = phases.get(link) ?? { at: now, v: 0 };
  p.v += (now - p.at) * rate; p.at = now; phases.set(link, p); return p.v;
}

/** Chevrons travelling along a cubic bezier c = [x0,y0,x1,y1,x2,y2,x3,y3], pointing the way it runs; the caller sets stroke, width and alpha; none drawn under reduced motion. */
export function flowChevrons(g, link, c, s, { n = 2, speed = 40, seed = 0, size = 5 } = {}) {
  if (reduced()) return;
  const L = Math.hypot(c[6] - c[0], c[7] - c[1]) || 1, t0 = phaseOf(link, speed / L) + seed, k = size / Math.max(s, 0.5);
  for (let i = 0; i < n; i++) {
    const t = (((t0 + i / n) % 1) + 1) % 1, u = 1 - t;
    const x = u * u * u * c[0] + 3 * u * u * t * c[2] + 3 * u * t * t * c[4] + t * t * t * c[6], y = u * u * u * c[1] + 3 * u * u * t * c[3] + 3 * u * t * t * c[5] + t * t * t * c[7];
    const dx = 3 * u * u * (c[2] - c[0]) + 6 * u * t * (c[4] - c[2]) + 3 * t * t * (c[6] - c[4]), dy = 3 * u * u * (c[3] - c[1]) + 6 * u * t * (c[5] - c[3]) + 3 * t * t * (c[7] - c[5]), m = Math.hypot(dx, dy) || 1, ux = dx / m, uy = dy / m;
    g.beginPath(); g.moveTo(x - ux * k - uy * k, y - uy * k + ux * k); g.lineTo(x, y); g.lineTo(x - ux * k + uy * k, y - uy * k - ux * k); g.stroke();
  }
}
