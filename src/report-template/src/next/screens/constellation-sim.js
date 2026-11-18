// Live force layout for the overview graph, on the same d3-force engine the Correlated Finding graph uses (force-graph's d3-force-3d). Pure: no DOM; the screen steps it each frame and it stops ticking once settled.
import { forceSimulation, forceLink, forceManyBody, forceCollide } from "d3-force-3d";

const ALPHA_MIN = 0.02;
/** Builds a simulation over the model's module / orb / satellite objects (they gain vx, vy, fx, fy). Each node keeps a home near its laid-out spot. */
export function createSim(model) {
  const core = { x: 0, y: 0, fx: 0, fy: 0, kind: "core", cr: 60, kids: [] }, ns = [core], ls = [];
  let alpha = 0.5;
  const add = (n, kind, cr) => { n.kind = kind; n.cr = cr; n.ox = n.hx = n.x; n.oy = n.hy = n.y; n.vx = n.vy = 0; n.fx = n.fy = null; n.kids = []; ns.push(n); return n; };
  const link = (a, b, k) => ls.push({ source: a, target: b, k, len: Math.hypot(a.x - b.x, a.y - b.y) || 1 });
  for (const m of model.modules) {
    add(m, "mod", 52); link(core, m, 0.04);
    for (const o of m.orbs) { add(o, "orb", 24); link(m, o, 0.4); m.kids.push(o); }
    for (const s of m.sats) { const par = s.to >= 0 ? m.orbs[s.to] : m; add(s, "sat", 14); link(par, s, 0.4); par.kids.push(s); if (par !== m) m.kids.push(s); }
  }
  for (const [p, q] of model.groupLinks ?? []) link(p, q, 0.012);
  const home = () => { for (const n of ns) { if (n.fx != null) continue; n.vx += (n.hx - n.x) * 0.045; n.vy += (n.hy - n.y) * 0.045; } };
  const sim = forceSimulation(ns).numDimensions(2).alphaDecay(0).velocityDecay(0.5).stop()
    .force("link", forceLink(ls).strength((l) => l.k).distance((l) => l.len))
    .force("charge", forceManyBody().strength((n) => (n.kind === "mod" ? -70 : n.kind === "orb" ? -14 : -5)).distanceMax(360))
    .force("collide", forceCollide((n) => n.cr).strength(0.5).iterations(1))
    .force("home", home);
  return {
    nodes: ns,
    /** One frame while hot; returns false once settled (alpha under alphaMin), so the screen can stop ticking and idle. */
    step() { if (alpha < ALPHA_MIN) return false; alpha *= 0.985; sim.alpha(alpha).tick(); return true; },
    get active() { return alpha >= ALPHA_MIN; },
    boost() { alpha = Math.max(alpha, 0.9); },
    /** Hold a node at x,y (a drag or a drop); its children's homes move with it so they stay attached; `rigid` also moves them now (reduced motion). */
    pin(n, x, y, rigid = false) {
      const dx = x - n.x, dy = y - n.y;
      for (const c of n.kids) { c.hx += dx; c.hy += dy; if (rigid) { c.x += dx; c.y += dy; } }
      n.hx = x; n.hy = y; n.x = x; n.y = y; n.fx = x; n.fy = y; n.vx = n.vy = 0; alpha = Math.max(alpha, 0.6);
    },
    release(n) { n.fx = n.fy = null; },
    /** Let every dragged node go and send every home back to its laid-out spot; the springs glide them there. */
    reset() { for (const n of ns) if (n !== core) { n.fx = n.fy = null; n.hx = n.ox; n.hy = n.oy; } alpha = 0.9; },
  };
}
