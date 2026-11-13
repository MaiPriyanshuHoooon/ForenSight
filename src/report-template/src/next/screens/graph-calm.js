// Shared force-graph calm: lay out invisibly, then freeze every node, so a click or a drag never re-heats the simulation.
export const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

/** Call on a new ForceGraph after its forces are set and BEFORE the first graphData(). settle() runs after every layout.
 *  live: a drag thaws the other nodes for a gentle, bounded spring (neighbours follow, the rest barely move), then everything freezes again where it ends up. */
export function calm(G, { warmup = 280, settle, live = false } = {}) {
  G.warmupTicks(warmup).cooldownTicks(0);
  const nodes = () => G.graphData().nodes;
  let hot = false, dragging = false, baseCharge = null;
  // author-fixed nodes (fx already set) are never touched; the rest are frozen where the layout left them
  const lock = () => nodes().forEach((n) => { if (n.fx == null) { n.fx = n.x; n.__auto = true; } if (n.fy == null) n.fy = n.y; n.vx = n.vy = 0; });
  const cool = () => { hot = false; if (baseCharge != null) { G.d3Force("charge")?.strength(baseCharge); baseCharge = null; } G.d3VelocityDecay(0.4).cooldownTime(15000); };
  G.onEngineStop(() => { lock(); G.cooldownTicks(0); if (hot) cool(); settle?.(); });
  if (live && !reduced()) {
    G.onNodeDrag((n) => {
      if (!dragging) {
        dragging = true; hot = true;
        nodes().forEach((m) => { if (m !== n && m.__auto) { m.fx = m.fy = undefined; m.__auto = false; } });
        const ch = G.d3Force("charge"); if (ch) { baseCharge = ch.strength(); ch.strength(baseCharge * 0.3); }
        G.cooldownTicks(Infinity).cooldownTime(Infinity).d3VelocityDecay(0.55);
      }
      G.d3AlphaTarget(0.18);
    });
    // drop: pin the dragged node, stop feeding the simulation, and let it cool for about two seconds, then onEngineStop freezes everything
    G.onNodeDragEnd((n) => { dragging = false; n.fx = n.x; n.fy = n.y; n.__auto = true; G.d3AlphaTarget(0).cooldownTicks(120).cooldownTime(2500); });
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
