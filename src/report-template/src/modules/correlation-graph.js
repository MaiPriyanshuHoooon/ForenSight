import ForceGraph from "force-graph";
import { readThemeColors, severityColor } from "./theme.js";
import { showTip, hideTip, leaf, onPinch, reducedMotion, minOf } from "./correlation-ui.js";
import { ICON_PATHS, itemRows } from "./correlation-flow.js";
import { FONT_STACK } from "./font.js";

// Graph tab: every finding's chain in one network (vendored force-graph 1.51.4, bundled by Vite; nothing is fetched).
// Each finding gets its own spoke out from the most common account; dragged nodes stay where they are dropped.

let ICON2D = null;

export function createGraph(host, ctx) {
  ICON2D ??= Object.fromEntries(Object.entries(ICON_PATHS).map(([k, d]) => [k, new Path2D(d)]));
  const { findings } = ctx;
  const nodes = new Map(), links = [];
  const node = (id, kind, fi) => {
    if (!nodes.has(id)) nodes.set(id, { id, kind, fs: new Set(), label: leaf(id).slice(0, 28) });
    nodes.get(id).fs.add(fi);
    return nodes.get(id);
  };
  const acctCount = new Map();
  findings.forEach((f, fi) => {
    f.chain.forEach((c) => node(c.id, c.kind, fi));
    f.chain.slice(1).forEach((c, i) => links.push({ source: f.chain[i].id, target: c.id, verb: c.verb, f: fi }));
    const seen = new Set();
    f.steps.forEach((s) => {
      if (!s.account || seen.has(s.account)) return;
      seen.add(s.account);
      acctCount.set(s.account, (acctCount.get(s.account) ?? 0) + 1);
      node(`@${s.account}`, "account", fi).label = s.account;
      links.push({ source: `@${s.account}`, target: f.chain[s.node].id, verb: "acted", f: fi });
    });
  });
  // home layout: the busiest account in the centre, each finding outward on its own spoke
  const hub = [...acctCount.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];
  const placed = new Set();
  if (hub) { const n = nodes.get(`@${hub}`); n.hx = n.hy = 0; placed.add(n.id); }
  findings.forEach((f, fi) => {
    const ang = fi * 2 * Math.PI / Math.max(1, findings.length);
    const ids = [...f.chain.map((c) => c.id), ...[...nodes.values()].filter((n) => n.kind === "account" && n.fs.has(fi)).map((n) => n.id)].filter((id) => !placed.has(id) && placed.add(id));
    ids.forEach((id, j) => { const n = nodes.get(id), d = 80 + j * 70, o = j % 2 ? 26 : -26; n.hx = Math.cos(ang) * d - Math.sin(ang) * o; n.hy = (Math.sin(ang) * d + Math.cos(ang) * o) * 0.7; });
  });
  nodes.forEach((n) => { n.x = n.hx ?? 0; n.y = n.hy ?? 0; });

  let lastClick = { n: null, t: 0 }, labels = 0, fitted = false, hov = null, last = { clientX: 0, clientY: 0 };
  const sel = () => ctx.state.sel;
  const vis = (n) => [...n.fs].some((fi) => ctx.findingOn(findings[fi]));
  const tierCol = (fi) => severityColor(findings[fi].tier);
  host.addEventListener("mousemove", (e) => { last = e; if (hov) tipFor(hov, e); });
  const tipFor = (n, e) => (n.kind === "account"
    ? showTip(e, n.label, [["Type", "Account"], ["In findings", [...n.fs].map((fi) => findings[fi].shortName).join(", ")]])
    : showTip(e, n.label, itemRows(findings, n.id), n.fs.has(sel()) ? tierCol(sel()) : null));

  const still = reducedMotion(); // reduced motion: redraw only on interaction, chevrons parked
  const G = new ForceGraph(host)
    .backgroundColor("rgba(0,0,0,0)")
    .graphData({ nodes: [...nodes.values()], links })
    .nodeRelSize(9).autoPauseRedraw(still).enableZoomInteraction(false).cooldownTicks(160)
    .nodeLabel(() => "")
    .linkLabel(() => "")
    .onEngineStop(() => { if (!fitted) { fitted = true; G.zoomToFit(400, 60); } })
    .onNodeDragEnd((n) => { n.fx = n.x; n.fy = n.y; n.pinnedAt = performance.now(); })
    .onNodeClick((n) => {
      // a double click on a pinned node releases it; a single click selects its finding
      const now = performance.now(), dbl = lastClick.n === n && now - lastClick.t < 400;
      lastClick = { n, t: now };
      if (dbl && n.fx != null) { n.fx = n.fy = undefined; G.d3ReheatSimulation(); return; }
      if (!n.fs.has(sel())) ctx.select(minOf(n.fs));
    })
    .onNodeHover((n) => { hov = n; host.style.cursor = n ? "pointer" : ""; if (n) tipFor(n, last); else hideTip(); })
    .onRenderFramePre(() => { labels = 0; })
    .onRenderFramePost(() => { host.dataset.labels = labels; }) // drawn-label count, read by the headless check
    .linkCanvasObjectMode(() => "replace")
    .linkCanvasObject((l, g, s) => {
      const c = readThemeColors(), on = l.f === sel(), shown = ctx.findingOn(findings[l.f]), hot = ctx.state.hotId != null && (l.source.id === ctx.state.hotId || l.target.id === ctx.state.hotId);
      const a = l.source, b = l.target, dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len, r = 11;
      const sx = a.x + ux * r, sy = a.y + uy * r, ex = b.x - ux * r, ey = b.y - uy * r, L = len - 2 * r;
      g.globalAlpha = shown ? 1 : 0.08;
      g.lineCap = "round";
      g.strokeStyle = hot ? c.accentCyan : on ? c.glowBlue : c.lowSlate;
      g.lineWidth = (hot ? 2.6 : on ? 1.8 : 1) / s;
      g.globalAlpha *= on || hot ? 1 : 0.45;
      if (hot) { g.shadowColor = c.accentCyan; g.shadowBlur = 12; } // accent glow on the hovered step's edges
      g.beginPath(); g.moveTo(sx, sy); g.lineTo(ex, ey); g.stroke();
      g.shadowBlur = 0;
      if (on && L > 0) {
        const chev = (px, py, sz) => { g.beginPath(); g.moveTo(px - ux * sz - uy * sz, py - uy * sz + ux * sz); g.lineTo(px, py); g.lineTo(px - ux * sz + uy * sz, py - uy * sz - ux * sz); g.stroke(); };
        chev(ex, ey, 6 / s);
        const t = still ? 0 : performance.now() / 1000;
        for (let k = 0; k < 2; k++) { const d = (((t * 26) / L + k / 2) % 1) * (L - 8); chev(sx + ux * d, sy + uy * d, 3.5 / s); }
        g.font = `${10 / s}px ${FONT_STACK}`; g.fillStyle = c.textSecondary; g.textAlign = "center";
        g.fillText(l.verb, (a.x + b.x) / 2, (a.y + b.y) / 2 - 5 / s);
      }
      g.globalAlpha = 1;
    })
    .nodeCanvasObject((n, g, s) => {
      const c = readThemeColors(), shown = vis(n), on = shown && n.fs.has(sel()), col = on ? tierCol(sel()) : c.textMuted, r = 11, hot = n.id === ctx.state.hotId;
      if (hot) { g.save(); g.shadowColor = c.accentCyan; g.shadowBlur = 22; g.beginPath(); g.arc(n.x, n.y, r + 4, 0, 2 * Math.PI); g.strokeStyle = c.accentCyan; g.lineWidth = 2.5 / s; g.stroke(); g.restore(); } // accent glow on the hovered step
      g.globalAlpha = !shown ? 0.08 : on ? 1 : 0.5;
      g.beginPath(); g.arc(n.x, n.y, r, 0, 2 * Math.PI); g.fillStyle = c.bgBase; g.fill(); g.lineWidth = 2 / s; g.strokeStyle = col; g.stroke();
      const pinAge = n.fx != null && n.pinnedAt != null ? (performance.now() - n.pinnedAt) / 2000 : 1;
      if (pinAge < 1) { g.save(); g.globalAlpha *= 1 - pinAge; g.beginPath(); g.arc(n.x + r * 0.75, n.y - r * 0.75, 2.5 / s + 1, 0, 2 * Math.PI); g.fillStyle = c.accentCyan; g.fill(); g.restore(); } // the pinned dot fades over ~2 s
      g.save(); g.translate(n.x - 6.5, n.y - 6.5); g.scale(13 / 24, 13 / 24); g.strokeStyle = col; g.lineWidth = 2.6; g.lineCap = g.lineJoin = "round"; g.stroke(ICON2D[n.kind] ?? ICON2D.file); g.restore();
      g.fillStyle = on ? c.textPrimary : c.textSecondary; g.font = `${11 / s}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "top"; // labels keep one screen size at every zoom
      if (on || hot || n === hov) { g.fillText(n.label, n.x, n.y + r + 3); labels++; } // only the selected finding's nodes carry names; others on hover
      g.globalAlpha = 1;
    });
  G.d3Force("charge").strength(-90);
  G.d3Force("link").distance(60).strength(0.3);
  let ns = [];
  const home = (a) => ns.forEach((n) => { n.vx += ((n.hx ?? 0) - n.x) * a * 0.25; n.vy += ((n.hy ?? 0) - n.y) * a * 0.25; });
  home.initialize = (n) => { ns = n; };
  G.d3Force("home", home);
  // ponytail: O(n²) spacing pass, fine for a few hundred nodes; swap for d3.forceCollide if graphs grow
  G.d3Force("collide", () => {
    for (let i = 0; i < ns.length; i++) for (let j = i + 1; j < ns.length; j++) {
      const a = ns[i], b = ns[j], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1;
      if (d >= 80) continue;
      const k = ((80 - d) / d) * 0.5;
      if (a.fx == null) { a.x -= dx * k; a.y -= dy * k; }
      if (b.fx == null) { b.x += dx * k; b.y += dy * k; }
    }
  });
  // wheel zoom stays off in force-graph (a plain wheel scrolls the page); a trackpad pinch zooms here, touch pinch stays d3-zoom's
  onPinch(host, (f, x, y) => api.zoomAt(f, x, y), { touch: false });
  const api = {
    size(w, h) { G.width(w).height(h); },
    fit() { setTimeout(() => G.zoomToFit(300, 80), 60); }, // the card's default zoom: every node
    fitSelected() { setTimeout(() => G.zoomToFit(400, 60, (n) => n.fs.has(ctx.state.sel)), 60); }, // the expanded view opens on the selected finding
    zoom(f) { G.zoom(G.zoom() * f, 250); },
    // zooms about the pointer, so the point under it stays put (pinch)
    zoomAt(f, clientX, clientY) {
      const r = host.getBoundingClientRect(), sx = clientX - r.left, sy = clientY - r.top;
      const p = G.screen2GraphCoords(sx, sy), k = Math.max(0.2, Math.min(6, G.zoom() * f));
      G.zoom(k, 0);
      G.centerAt(p.x - (sx - r.width / 2) / k, p.y - (sy - r.height / 2) / k, 0);
    },
    unpinAll() { G.graphData().nodes.forEach((n) => { n.fx = n.fy = undefined; }); G.d3ReheatSimulation(); },
    pause() { G.pauseAnimation(); hideTip(); },
    resume() { G.resumeAnimation(); },
  };
  return api;
}
