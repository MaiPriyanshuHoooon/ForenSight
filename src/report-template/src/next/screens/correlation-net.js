// Correlation chains: every finding's chain as one force graph, or one finding as a flow strip (switch in the card). Dragged nodes stay put; laid out once, then frozen.
import ForceGraph from "force-graph";
import { el, vizCard, tipShow, tipHide, rgbVar, TIER_LABEL, TIER_RANK, seg, svgZoom, clear } from "./evkit.js";
import { leaf } from "../../modules/correlation-ui.js";
import { ICON_PATHS, itemRows } from "../../modules/correlation-flow.js";
import { calm, reduced, flowOffset } from "./graph-calm.js";
import { drawFlow } from "./correlation-flow-view.js";
import "./graphs.css";

const cssv = rgbVar;

export function networkCard(cx) {
  const { findings } = cx;
  const nodes = new Map(), links = [], acct = new Map();
  const node = (id, kind, fid) => { if (!nodes.has(id)) nodes.set(id, { id, kind, fs: new Set(), label: leaf(id).slice(0, 28) }); nodes.get(id).fs.add(fid); return nodes.get(id); };
  findings.forEach((f) => {
    f.chain.forEach((c) => node(c.id, c.kind, f.id));
    f.chain.slice(1).forEach((c, i) => links.push({ source: f.chain[i].id, target: c.id, verb: c.verb, f: f.id }));
    const seen = new Set();
    f.steps.forEach((s) => {
      if (!s.account || seen.has(s.account)) return;
      seen.add(s.account); acct.set(s.account, (acct.get(s.account) ?? 0) + 1);
      node(`@${s.account}`, "account", f.id).label = s.account;
      links.push({ source: `@${s.account}`, target: f.chain[s.node].id, verb: "acted", f: f.id });
    });
  });
  const hub = [...acct.entries()].sort((a, b) => b[1] - a[1])[0]?.[0], placed = new Set();
  if (hub) { const n = nodes.get(`@${hub}`); n.hx = n.hy = 0; placed.add(n.id); }
  findings.forEach((f, fi) => {
    const ang = (fi * 2 * Math.PI) / Math.max(1, findings.length);
    const ids = [...f.chain.map((c) => c.id), ...[...nodes.values()].filter((n) => n.kind === "account" && n.fs.has(f.id)).map((n) => n.id)].filter((id) => !placed.has(id) && placed.add(id));
    ids.forEach((id, j) => { const n = nodes.get(id), d = 80 + j * 70, o = j % 2 ? 26 : -26; n.hx = Math.cos(ang) * d - Math.sin(ang) * o; n.hy = (Math.sin(ang) * d + Math.cos(ang) * o) * 0.7; });
  });
  nodes.forEach((n) => { n.x = n.hx ?? 0; n.y = n.hy ?? 0; });

  const host = el("div", { class: "gv-host cor-graph" }), flowWrap = el("div", { class: "gv-flowwrap", hidden: "", tabindex: "0", "aria-label": "Flow of the chosen finding; Ctrl or Cmd with the wheel zooms, drag to pan" });
  const caption = el("p", { class: "cor-note", style: "margin:var(--s3) 0 0" });
  let G = null, cal = null, hov = null, last = { clientX: 0, clientY: 0 }, fitted = false, C = {}, mode = "graph", fz = null, flowId = null, animating = false;
  const pick = el("select", { class: "ev-select", "aria-label": "Finding shown in the flow strip", hidden: "", onChange: (e) => { flowId = e.target.value; cx.select(flowId); } });
  const modeSeg = seg([{ key: "graph", label: "Graph" }, { key: "flow", label: "Flow strip" }], "graph", (k) => setMode(k), "Chain view");
  const card = vizCard({
    title: "Chains of linked items", sub: "Graph: every finding's chain in one picture, joined by what the records share. Flow strip: one finding, record by record. Choose the view above. Drag a node and it stays.",
    ctrl: [pick],
    onZoom: (f) => (mode === "flow" ? fz?.zoom(f) : G?.zoom(G.zoom() * f, 250)),
    onReset: () => (mode === "flow" ? fz?.reset() : fit()),
    extraTools: [el("button", { type: "button", class: "txt", title: "Return every node to its place", "aria-label": "Re-layout", onClick: () => { if (G) { animate(true); cal.relayout(() => { fitted = false; }); } } }, "Re-layout")],
    onExpand: () => { size(); setTimeout(() => (mode === "flow" ? drawStrip() : fit()), 120); },
  });
  card.body.append(host, flowWrap);
  card.node.appendChild(caption);
  card.node.querySelector(".ev-body").style.overflow = "hidden";

  const sel = () => cx.state.sel, vis = (n) => [...n.fs].some((id) => cx.visible(cx.byId.get(id)));
  const tier = (id) => cx.byId.get(id)?.tier;
  const sevCol = (id) => cssv(`--sev-${tier(id) ?? "low"}`);
  const fit = () => setTimeout(() => G?.zoomToFit(300, 70), 60);
  const size = () => G?.width(host.clientWidth).height(host.clientHeight);
  // the only animation: flowing dashes on the selected finding's edges, slow and steady; off under reduced motion
  const animate = (on) => { const want = on && !reduced() && mode === "graph"; if (G && want !== animating) { animating = want; G.autoPauseRedraw(!want); } cal?.redraw(); };
  const wantFlow = () => sel() != null && cx.visible(cx.byId.get(sel()));
  const tipFor = (n, e) => (n.kind === "account" ? tipShow(e, n.label, [["Type", "Account"], ["In findings", [...n.fs].map((id) => cx.byId.get(id)?.shortName).join(", ")]]) : tipShow(e, n.label, itemRows(findings, n.id), n.fs.has(sel()) ? sevCol(sel()) : null));
  const ICON = Object.fromEntries(Object.entries(ICON_PATHS).map(([k, d]) => [k, new Path2D(d)]));
  host.addEventListener("pointermove", (e) => { last = e; if (hov) tipFor(hov, e); });
  host.addEventListener("pointerleave", tipHide);

  // ---- flow strip ----
  const list = () => findings.filter(cx.visible);
  function drawStrip() {
    clear(flowWrap);
    const l = list();
    pick.replaceChildren(...l.map((f) => el("option", { value: f.id, selected: f.id === flowId }, `${f.shortName} (${TIER_LABEL[f.tier]})`)));
    const f = cx.byId.get(flowId);
    if (!f || !l.includes(f)) { flowWrap.appendChild(el("p", { class: "gv-empty" }, "No finding matches these filters.")); return; }
    const svg = drawFlow(f, cx);
    flowWrap.appendChild(svg);
    // size the box to the strip (as scaled to the card width), never taller than the default
    flowWrap.style.height = card.isOpen() ? "" : `${Math.min(520, Math.ceil(+svg.dataset.h * Math.min(1, (flowWrap.clientWidth - 4) / +svg.dataset.w)) + 4)}px`;
    fz = svgZoom(flowWrap, svg, { min: 0.4, max: 3 });
    fz.refit(1);
  }
  function setMode(k) {
    mode = k; modeSeg.set(k);
    host.hidden = k !== "graph"; flowWrap.hidden = k !== "flow"; pick.hidden = k !== "flow";
    if (k === "flow") { G?.pauseAnimation(); tipHide(); const l = list(); flowId = sel() && l.some((f) => f.id === sel()) ? sel() : flowId && l.some((f) => f.id === flowId) ? flowId : l[0]?.id; if (flowId) cx.select(flowId); requestAnimationFrame(drawStrip); }
    else { ensure(); G.resumeAnimation(); size(); animate(wantFlow()); }
  }

  function ensure() {
    if (G) return;
    G = new ForceGraph(host).backgroundColor("rgba(0,0,0,0)")
      .nodeRelSize(9).enableZoomInteraction(false).nodeLabel(() => "").linkLabel(() => "")
      .onNodeClick((n) => {
        const id = [...n.fs].sort((a, b) => cx.byId.get(a).index - cx.byId.get(b).index)[0];
        if (!n.fs.has(sel())) { cx.select(id, { stay: true }); animate(true); }
        caption.replaceChildren(...selCaption());
      })
      .onNodeHover((n) => { hov = n; host.style.cursor = n ? "pointer" : ""; if (n) tipFor(n, last); else tipHide(); cal.redraw(); })
      .onRenderFramePre(() => { C = { tint: cssv("--tint"), l1: cssv("--label-1"), l2: cssv("--label-2"), l3: cssv("--label-3"), bg: cssv("--canvas"), data: cssv("--data") }; if (!host.isConnected) G.pauseAnimation(); })
      .linkCanvasObjectMode(() => "replace")
      .linkCanvasObject((l, g, s) => {
        const on = l.f === sel(), shown = cx.visible(cx.byId.get(l.f)), a = l.source, b = l.target, r = 11;
        const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len;
        if (len <= 2 * r) return;
        // a gentle arc, always bowing the same way for a given direction, so flow reads left to right
        const sx = a.x + ux * r, sy = a.y + uy * r, ex = b.x - ux * r, ey = b.y - uy * r, bow = Math.min(34, len * 0.16), mx = (sx + ex) / 2 - uy * bow, my = (sy + ey) / 2 + ux * bow;
        g.globalAlpha = (shown ? 1 : 0.08) * (on ? 1 : 0.45); g.lineCap = "round"; g.strokeStyle = on ? C.tint : C.data; g.lineWidth = (on ? 1.8 : 1) / s;
        g.beginPath(); g.moveTo(sx, sy); g.quadraticCurveTo(mx, my, ex, ey);
        if (on && shown) { g.setLineDash([7 / s, 6 / s]); g.lineDashOffset = flowOffset() / s; }
        g.stroke(); g.setLineDash([]);
        const tx = ex - mx, ty = ey - my, tl = Math.hypot(tx, ty) || 1, hx = tx / tl, hy = ty / tl, z = 6 / s;
        g.beginPath(); g.moveTo(ex - hx * z - hy * z * 0.6, ey - hy * z + hx * z * 0.6); g.lineTo(ex, ey); g.lineTo(ex - hx * z + hy * z * 0.6, ey - hy * z - hx * z * 0.6); g.stroke();
        if (on) { g.font = `${10 / s}px sans-serif`; g.fillStyle = C.l2; g.textAlign = "center"; g.fillText(l.verb, (sx + ex) / 2 + (mx - (sx + ex) / 2) / 2, (sy + ey) / 2 + (my - (sy + ey) / 2) / 2 - 5 / s); }
        g.globalAlpha = 1;
      })
      .nodeCanvasObject((n, g, s) => {
        const shown = vis(n), on = shown && n.fs.has(sel()), col = on ? sevCol(sel()) : C.l3, r = 11;
        g.globalAlpha = !shown ? 0.08 : on ? 1 : 0.55;
        g.beginPath(); g.arc(n.x, n.y, r, 0, 2 * Math.PI); g.fillStyle = C.bg; g.fill(); g.lineWidth = 2 / s; g.strokeStyle = col; g.stroke();
        g.save(); g.translate(n.x - 6.5, n.y - 6.5); g.scale(13 / 24, 13 / 24); g.strokeStyle = col; g.lineWidth = 2.6; g.lineCap = g.lineJoin = "round"; g.stroke(ICON[n.kind] ?? ICON.file); g.restore();
        if (on || n === hov) { g.fillStyle = on ? C.l1 : C.l2; g.font = `${11 / s}px ui-monospace, monospace`; g.textAlign = "center"; g.textBaseline = "top"; g.fillText(n.label, n.x, n.y + r + 3); }
        g.globalAlpha = 1;
      });
    G.d3Force("charge").strength(-90); G.d3Force("link").distance(60).strength(0.3);
    let ns = [];
    const home = (a) => ns.forEach((n) => { if (n.fx != null) return; n.vx += ((n.hx ?? 0) - n.x) * a * 0.25; n.vy += ((n.hy ?? 0) - n.y) * a * 0.25; });
    home.initialize = (n) => { ns = n; };
    G.d3Force("home", home);
    // ponytail: O(n^2) spacing pass, fine for a few hundred nodes; swap for d3.forceCollide if graphs grow
    G.d3Force("collide", () => { for (let i = 0; i < ns.length; i++) for (let j = i + 1; j < ns.length; j++) { const a = ns[i], b = ns[j], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1; if (d >= 80) continue; const k = ((80 - d) / d) * 0.5; if (a.fx == null) { a.x -= dx * k; a.y -= dy * k; } if (b.fx == null) { b.x += dx * k; b.y += dy * k; } } });
    host.addEventListener("wheel", (e) => { if (!(e.ctrlKey || e.metaKey)) return; e.preventDefault(); G.zoom(Math.max(0.2, Math.min(6, G.zoom() * Math.exp(-e.deltaY * 0.01))), 0); }, { passive: false });
    cal = calm(G, { settle: () => { if (!fitted) { fitted = true; G.zoomToFit(400, 70); } animate(wantFlow()); } });
    size();
    G.graphData({ nodes: [...nodes.values()], links });
  }
  const selCaption = () => { const f = cx.byId.get(sel()); return f ? [`Selected: ${f.title} (${TIER_LABEL[f.tier]}). `, el("button", { type: "button", class: "link", onClick: () => cx.showFinding(f.id) }, "Show it in the findings list")] : []; };
  return {
    node: card.node, setMode,
    show() { if (mode === "flow") { requestAnimationFrame(drawStrip); } else { ensure(); G.resumeAnimation(); size(); if (!fitted) fit(); } caption.replaceChildren(...selCaption()); },
    hide() { G?.pauseAnimation(); tipHide(); },
    // a filter or selection changed: repaint only, the layout is never re-run
    refresh() { if (mode === "flow") { const l = list(); if (!l.some((f) => f.id === flowId)) flowId = sel() ?? l[0]?.id; drawStrip(); } else { animate(wantFlow()); } caption.replaceChildren(...selCaption()); },
  };
}
