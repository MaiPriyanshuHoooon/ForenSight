// Live force layout for the overview graph, on the same d3-force engine the Correlated Finding graph uses (force-graph's d3-force-3d). Pure: no DOM; the screen steps it, it settles and stops ticking, and while drifting it floats slowly around each node's home.
import { forceSimulation, forceLink, forceManyBody, forceCollide } from "d3-force-3d";

const TAU = Math.PI * 2, ALPHA_MIN = 0.02, ALPHA_DRIFT = 0.025, HOT = 0.06, RIPPLE_R = 900, RIPPLE_K = 0.8;
/** Builds a simulation over the model's module / orb / satellite objects (they gain vx, vy, fx, fy) plus the device core at 0,0. Each node keeps a home near its laid-out spot. */
export function createSim(model) {
  const core = { x: 0, y: 0, kids: [] }, ns = [], ls = [];
  let alpha = 0.5, t = 0, drifting = false, dragging = null, dragKids = null, delta = [0, 0];
  const add = (n, kind, cr, amp) => { n.kind = kind; n.cr = cr; n.ox = n.hx = n.x; n.oy = n.hy = n.y; n.amp = amp; n.ph = ((ns.length * 2654435761) >>> 0) / 4294967296 * TAU; n.w = 0.00022 + (((ns.length * 40503) >>> 0) % 1000) / 1000 * 0.00018; n.vx = n.vy = 0; n.fx = n.fy = null; n.kids ??= []; ns.push(n); return n; };
  const link = (a, b, k) => ls.push({ source: a, target: b, k, len: Math.hypot(a.x - b.x, a.y - b.y) || 1 });
  add(core, "core", 60, 0); core.fx = 0; core.fy = 0;
  for (const m of model.modules) {
    m.kids = []; add(m, "mod", 52, 6); link(core, m, 0.04); core.kids.push(m);
    for (const o of m.orbs) { o.kids = []; add(o, "orb", 24, 5); link(m, o, 0.4); m.kids.push(o); }
    for (const s of m.sats) { const par = s.to >= 0 ? m.orbs[s.to] : m; s.kids = []; add(s, "sat", 14, 4); link(par, s, 0.4); par.kids.push(s); if (par !== m) m.kids.push(s); }
  }
  for (const [p, q] of model.groupLinks ?? []) link(p, q, 0.012);
  const home = () => { for (const n of ns) { if (n.fx != null) continue; const dx = drifting ? Math.cos(t * n.w + n.ph) * n.amp : 0, dy = drifting ? Math.sin(t * n.w * 0.8 + n.ph) * n.amp : 0; n.vx += (n.hx + dx - n.x) * 0.045; n.vy += (n.hy + dy - n.y) * 0.045; } };
  // while a node is dragged, the others are carried a little by its motion (falling off with distance) and the near ones give way; homes are untouched, so it all settles back on release
  const ripple = () => {
    if (!dragging) return; const d = dragging, [ddx, ddy] = delta; delta = [0, 0];
    for (const n of ns) {
      if (n === d || n.fx != null || dragKids?.has(n)) continue;
      const dx = n.x - d.x, dy = n.y - d.y, dist = Math.hypot(dx, dy) || 1, f = Math.exp(-dist / RIPPLE_R), gap = d.cr + n.cr + 40;
      n.vx += ddx * RIPPLE_K * f; n.vy += ddy * RIPPLE_K * f;
      if (dist < gap) { const push = (gap - dist) * 0.08; n.vx += (dx / dist) * push; n.vy += (dy / dist) * push; }
    }
  };
  const sim = forceSimulation(ns).numDimensions(2).alphaDecay(0).velocityDecay(0.5).stop()
    .force("link", forceLink(ls).strength((l) => l.k).distance((l) => l.len))
    .force("charge", forceManyBody().strength((n) => (n.kind === "mod" ? -70 : n.kind === "orb" ? -14 : -5)).distanceMax(360))
    .force("collide", forceCollide((n) => n.cr).strength(0.5).iterations(1))
    .force("home", home).force("ripple", ripple);
  const shift = (n, dx, dy, rigid, seen) => { for (const c of n.kids) { if (seen.has(c)) continue; seen.add(c); c.hx += dx; c.hy += dy; if (rigid) { c.x += dx; c.y += dy; } shift(c, dx, dy, rigid, seen); } };
  return {
    nodes: ns, core,
    /** One frame (dt in ms) while hot; with `drift` it keeps a low alpha so nodes float, otherwise it returns false once settled (alpha under alphaMin) and the screen idles. */
    step(dt = 16, drift = false) {
      drifting = drift; if (drift) t += dt;
      if (!drift && alpha < ALPHA_MIN) return false;
      alpha = Math.max(alpha * 0.985, drift ? ALPHA_DRIFT : 0); sim.alpha(alpha).tick(); return true;
    },
    get active() { return alpha >= ALPHA_MIN; },
    get hot() { return alpha >= HOT; },
    boost() { alpha = Math.max(alpha, 0.9); },
    /** Hold a node at x,y (a drag or a drop); everything linked below it has its home moved with it so it stays attached; `rigid` also moves them now (reduced motion). */
    pin(n, x, y, rigid = false) {
      const dx = x - n.x, dy = y - n.y, seen = new Set([n]); shift(n, dx, dy, rigid, seen); dragging = n; dragKids = seen; delta[0] += dx; delta[1] += dy;
      n.hx = x; n.hy = y; n.x = x; n.y = y; n.fx = x; n.fy = y; n.vx = n.vy = 0; alpha = Math.max(alpha, 0.6);
    },
    release(n) { n.fx = n.fy = null; },
    /** The drag is over: the ripple stops and the carried nodes settle back to their homes; the dropped node stays pinned. */
    endDrag() { dragging = null; dragKids = null; delta = [0, 0]; },
    /** Let every dragged node go (the core too) and send every home back to its laid-out spot; the springs glide them there. */
    reset() { for (const n of ns) { n.fx = n.fy = null; n.hx = n.ox; n.hy = n.oy; } alpha = 0.9; },
  };
}
