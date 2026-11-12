// Shared force-graph calm: lay out invisibly, then freeze every node, so a click or a drag never re-heats the simulation.
export const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

/** Call on a new ForceGraph after its forces are set and BEFORE the first graphData(). settle() runs after every layout. */
export function calm(G, { warmup = 280, settle } = {}) {
  G.warmupTicks(warmup).cooldownTicks(0);
  const nodes = () => G.graphData().nodes;
  // author-fixed nodes (fx already set) are never touched; the rest are frozen where the layout left them
  const lock = () => nodes().forEach((n) => { if (n.fx == null) { n.fx = n.x; n.__auto = true; } if (n.fy == null) n.fy = n.y; n.vx = n.vy = 0; });
  G.onEngineStop(() => { lock(); G.cooldownTicks(0); settle?.(); });
  return {
    // force-graph repaints only on events when idle; this asks for one frame (hover and selection changes)
    redraw: () => G.zoom(G.zoom()),
    // an explicit action only: free every frozen node, let the layout relax once, freeze again
    relayout(prep) { nodes().forEach((n) => { if (n.__auto) { n.fx = n.fy = undefined; n.__auto = false; } }); prep?.(); G.cooldownTicks(160).d3ReheatSimulation(); },
  };
}

/** Steady dash offset for a flowing edge, in canvas units per second; 0 under reduced motion. */
export const flowOffset = (speed = 14) => (reduced() ? 0 : -((performance.now() / 1000) * speed));
