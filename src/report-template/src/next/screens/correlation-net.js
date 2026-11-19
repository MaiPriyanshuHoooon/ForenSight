// Correlation chains: every finding's chain as one force graph, or one finding as a flow strip (switch in the card). Dragged nodes stay put; laid out once, then frozen.
import ForceGraph from "force-graph";
import { el, vizCard, tipShow, tipHide, rgbVar, TIER_LABEL, TIER_RANK, seg, svgZoom, clear } from "./evkit.js";
import { leaf, ellipsize } from "../../modules/correlation-ui.js";
import { ICON_PATHS, itemRows } from "../../modules/correlation-flow.js";
import { calm, reduced } from "./graph-calm.js";
import { drawFlow } from "./correlation-flow-view.js";
import "./graphs.css";
import { FONT_STACK } from "../../modules/font.js";

const cssv = rgbVar;

/** opts.single: one finding (flow strip first, graph second, no finding picker); opts.graphOnly: the all-findings graph without the view switch. */
export function networkCard(cx, opts = {}) {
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
      links.push({ source: `@${s.account}`, target: f.chain[s.node].id, verb: "account", f: f.id });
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

  const host = el("div", { class: "gv-host cor-graph" }), flowWrap = el("div", { class: "gv-flowwrap", hidden: "", tabindex: "0", "aria-label": "Flow strip of the chosen correlated finding. Drag to pan. Ctrl or Cmd with the wheel zooms." });
  const PAD = 70, SANS = FONT_STACK;
  const caption = el("p", { class: "cor-note", style: "margin:var(--s3) 0 0" });
  let G = null, cal = null, hov = null, last = { clientX: 0, clientY: 0 }, fitted = false, C = {}, mode = opts.single ? "flow" : "graph", fz = null, flowId = opts.single ? opts.id : null, animating = false;
  const pick = el("select", { class: "ev-select", "aria-label": "Correlated finding shown in the flow strip", hidden: "", onChange: (e) => { flowId = e.target.value; cx.select(flowId); } });
  const modeOpts = [{ key: "graph", label: "Graph" }, { key: "flow", label: "Flow Strip" }], modeSeg = seg(opts.single ? modeOpts.reverse() : modeOpts, mode, (k) => setMode(k), "View");
  const card = vizCard({
    title: opts.single ? "How the Steps Connect" : "All Correlated Findings in One Graph", sub: opts.single ? "" : "Drag a node to move it; Reset Layout releases it. Ctrl or Cmd with the wheel zooms. Select a node to see its correlated finding.",
    ctrl: opts.graphOnly ? [] : opts.single ? [modeSeg.node] : [modeSeg.node, pick],
    onZoom: (f) => (mode === "flow" ? fz?.zoom(f) : G?.zoom(G.zoom() * f, 250)),
    onReset: () => (mode === "flow" ? fz?.reset() : fit()),
    extraTools: [el("button", { type: "button", class: "txt", title: "Return every node to its place", "aria-label": "Reset Layout", onClick: () => { if (G) { cal.relayout(() => { fitted = false; }); } } }, "Reset Layout")],
    onExpand: () => { size(); setTimeout(() => (mode === "flow" ? drawStrip() : fit()), 120); },
  });
  card.body.append(host, flowWrap);
  if (opts.single) { host.hidden = true; flowWrap.hidden = false; }
  if (!opts.single) card.node.appendChild(caption);
  const reading = el("p", { class: "cor-note", style: "margin:var(--s3) 0 0" }, "Steps are in time order; the label on each connector shows what links the two artefacts."); reading.hidden = mode !== "flow"; card.node.appendChild(reading);
  card.node.querySelector(".ev-body").style.overflow = "hidden";

  const sel = () => cx.state.sel, vis = (n) => [...n.fs].some((id) => cx.visible(cx.byId.get(id)));
  const tier = (id) => cx.byId.get(id)?.tier;
  const sevCol = (id) => cssv(`--sev-${tier(id) ?? "low"}`);
  // a single finding opens framed on its own nodes (never zoomed past 1.1); the rest of the graph stays in place, dimmed, reachable by pan and zoom-out
  function fitSel() {
    const ns = G.graphData().nodes.filter((n) => n.fs.has(sel()));
    if (!ns.length) return G.zoomToFit(300, PAD);
    const x0 = Math.min(...ns.map((n) => n.x)), x1 = Math.max(...ns.map((n) => n.x)), y0 = Math.min(...ns.map((n) => n.y)), y1 = Math.max(...ns.map((n) => n.y));
    const k = Math.max(0.15, Math.min(1.1, (host.clientWidth - 160) / Math.max(1, x1 - x0), (host.clientHeight - 130) / Math.max(1, y1 - y0)));
    G.zoom(k, 0); G.centerAt((x0 + x1) / 2, (y0 + y1) / 2 + 8 / k, 0);
  }
  const fit = () => setTimeout(() => (opts.single ? fitSel() : G?.zoomToFit(300, PAD)), 60);
  const size = () => G?.width(host.clientWidth).height(host.clientHeight);
  // main's flowing arrows: the selected finding's edges run continuously, also while a node is dragged; paused off screen, in print and under reduced motion
  let onScreen = true, printing = false;
  const animate = () => { const want = wantFlow() && onScreen && !printing && !reduced(); if (G && want !== animating) { animating = want; G.autoPauseRedraw(!want); } cal?.redraw(); };
  addEventListener("beforeprint", () => { printing = true; animate(); }); addEventListener("afterprint", () => { printing = false; animate(); });
  const wantFlow = () => sel() != null && cx.visible(cx.byId.get(sel()));
  const tipFor = (n, e) => (n.kind === "account" ? tipShow(e, n.label, [["Type", "Account"], ["Correlated findings", [...n.fs].map((id) => cx.byId.get(id)?.shortName).join(", ")]]) : tipShow(e, n.label, itemRows(findings, n.id), n.fs.has(sel()) ? sevCol(sel()) : null));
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
    if (!f || !l.includes(f)) { flowWrap.appendChild(el("p", { class: "gv-empty" }, "No correlated findings match these filters.")); return; }
    const svg = drawFlow(f, cx);
    flowWrap.appendChild(svg);
    // size the box to the strip (as scaled to the card width), never taller than the default
    flowWrap.style.height = card.isOpen() ? "" : `${Math.min(opts.single ? 400 : 520, Math.ceil(+svg.dataset.h * Math.min(1, (flowWrap.clientWidth - 4) / +svg.dataset.w)) + 4)}px`;
    fz = svgZoom(flowWrap, svg, { min: 0.4, max: 3 });
    fz.refit(1);
  }
  function setMode(k) {
    mode = k; modeSeg.set(k);
    host.hidden = k !== "graph"; flowWrap.hidden = k !== "flow"; pick.hidden = k !== "flow"; reading.hidden = k !== "flow";
    if (k === "flow") { G?.pauseAnimation(); tipHide(); const l = list(); flowId = sel() && l.some((f) => f.id === sel()) ? sel() : flowId && l.some((f) => f.id === flowId) ? flowId : l[0]?.id; if (flowId) cx.select(flowId); requestAnimationFrame(drawStrip); }
    else { ensure(); G.resumeAnimation(); size(); animate(); }
  }

  function ensure() {
    if (G) return;
    G = new ForceGraph(host).backgroundColor("rgba(0,0,0,0)")
      .nodeRelSize(9).enableZoomInteraction(false).nodeLabel(() => "").linkLabel(() => "")
      .onNodeClick((n) => {
        const id = [...n.fs].sort((a, b) => cx.byId.get(a).index - cx.byId.get(b).index)[0];
        if (!n.fs.has(sel())) { cx.select(id, { stay: true }); }
        caption.replaceChildren(...selCaption());
      })
      .onNodeHover((n) => { hov = n; host.style.cursor = n ? "pointer" : ""; if (n) tipFor(n, last); else tipHide(); cal.redraw(); })
      .onRenderFramePre((g, s) => { placeLabels(g, s); C = { tint: cssv("--tint"), l1: cssv("--label-1"), l2: cssv("--label-2"), l3: cssv("--label-3"), bg: cssv("--canvas"), data: cssv("--data") }; if (!host.isConnected) G.pauseAnimation(); })
      .linkCanvasObjectMode(() => "replace")
      .linkCanvasObject((l, g, s) => {
        // main's look: a straight edge between node rims, a chevron at the head and two flowing along the selected finding's edges
        const on = l.f === sel(), shown = cx.visible(cx.byId.get(l.f)), a = l.source, b = l.target, r = 11;
        const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len;
        if (len <= 2 * r) return;
        const sx = a.x + ux * r, sy = a.y + uy * r, ex = b.x - ux * r, ey = b.y - uy * r, L = len - 2 * r;
        g.globalAlpha = (shown ? 1 : 0.08) * (on ? 1 : 0.45); g.lineCap = g.lineJoin = "round"; g.strokeStyle = on ? C.tint : C.data; g.lineWidth = (on ? 1.8 : 1) / s;
        g.beginPath(); g.moveTo(sx, sy); g.lineTo(ex, ey); g.stroke();
        if (on && L > 0) {
          const chev = (px, py, sz) => { g.beginPath(); g.moveTo(px - ux * sz - uy * sz, py - uy * sz + ux * sz); g.lineTo(px, py); g.lineTo(px - ux * sz + uy * sz, py - uy * sz - ux * sz); g.stroke(); };
          chev(ex, ey, 6 / s);
          const t = reduced() || printing ? 0 : performance.now() / 1000;
          for (let k = 0; k < 2; k++) { const d = (((t * 26) / L + k / 2) % 1) * (L - 8); chev(sx + ux * d, sy + uy * d, 3.5 / s); }
          g.font = `${10 / s}px ${SANS}`; g.fillStyle = C.l2; g.textAlign = "center"; g.fillText(l.verb, (a.x + b.x) / 2, (a.y + b.y) / 2 - 5 / s);
        }
        g.globalAlpha = 1;
      })
      .nodeCanvasObject((n, g, s) => {
        const shown = vis(n), on = shown && n.fs.has(sel()), col = on ? sevCol(sel()) : C.l3, r = 11;
        g.globalAlpha = !shown ? 0.08 : on ? 1 : 0.55;
        g.beginPath(); g.arc(n.x, n.y, r, 0, 2 * Math.PI); g.fillStyle = C.bg; g.fill(); g.lineWidth = 2 / s; g.strokeStyle = col; g.stroke();
        g.save(); g.translate(n.x - 6.5, n.y - 6.5); g.scale(13 / 24, 13 / 24); g.strokeStyle = col; g.lineWidth = 2.6; g.lineCap = g.lineJoin = "round"; g.stroke(ICON[n.kind] ?? ICON.file); g.restore();
        if (on || n === hov) { g.fillStyle = on ? C.l1 : C.l2; const lb = n.__lb ?? { x: n.x, y: n.y + r + 3, al: "center", bl: "top", t: n.label }; g.font = `${11 / s}px ${SANS}`; g.textAlign = lb.al; g.textBaseline = lb.bl; g.fillText(lb.t, lb.x, lb.y); }
        g.globalAlpha = 1;
      });
    // label collision: below, above, right, left in turn, else ellipsise; recomputed only when a position, the selection or the zoom changed
    let lkey = ""; document.fonts?.ready.then(() => { lkey = ""; }); // remeasure once Inter has loaded
    function placeLabels(g, s) {
      const ns = G.graphData().nodes, key = `${sel()}|${hov?.id}|${s.toFixed(2)}|` + ns.map((n) => `${n.x | 0},${n.y | 0},${vis(n) ? 1 : 0}`).join(";");
      if (key === lkey) return; lkey = key;
      ns.forEach((n) => { n.__lb = null; });
      const r = 11, gap = 3 / s, box = [], px = 11 / s; g.font = `${px}px ${SANS}`;
      const pad = 3 / s, hit = (b) => box.some((o) => b.x0 - pad < o.x1 && b.x1 + pad > o.x0 && b.y0 - pad < o.y1 && b.y1 + pad > o.y0);
      const fitTxt = (t, w) => ellipsize(g, t, w);
      ns.forEach((n) => { if (vis(n)) box.push({ x0: n.x - r, x1: n.x + r, y0: n.y - r, y1: n.y + r }); }); // the visible circles are obstacles too
      links.forEach((l) => { if (l.f === sel() && l.source.x != null) { const mx = (l.source.x + l.target.x) / 2, my = (l.source.y + l.target.y) / 2, hw = (g.measureText(l.verb).width + 6 / s) / 2; box.push({ x0: mx - hw, x1: mx + hw, y0: my - 14 / s, y1: my + 4 / s }); } }); // the selected edges' verb labels are obstacles too
      ns.filter((n) => vis(n) && (n.fs.has(sel()) || n === hov)).sort((a, b) => a.y - b.y).forEach((n) => {
        const h = px * 1.15, cand = [[0, r + gap, "center", "top"], [0, -(r + gap), "center", "bottom"], [r + gap, 0, "left", "middle"], [-(r + gap), 0, "right", "middle"]];
        // whole label first, then ever shorter with an ellipsis; the full text stays in the hover tooltip
        for (const cap of [Infinity, 150 / s, 100 / s, 70 / s, 45 / s]) {
          const t = fitTxt(n.label, cap), w = g.measureText(t).width;
          for (const [dx, dy, al, bl] of cand) {
            const x0 = al === "center" ? n.x - w / 2 : al === "left" ? n.x + dx : n.x + dx - w, y0 = bl === "top" ? n.y + dy : bl === "bottom" ? n.y + dy - h : n.y - h / 2, b = { x0, x1: x0 + w, y0, y1: y0 + h };
            if (!hit(b)) { n.__lb = { x: n.x + dx, y: n.y + dy, al, bl, t }; box.push(b); return; }
          }
        }
        const t = fitTxt(n.label, 45 / s), w = g.measureText(t).width; // crowded beyond help: shortest label below
        n.__lb = { x: n.x, y: n.y + r + gap, al: "center", bl: "top", t }; box.push({ x0: n.x - w / 2, x1: n.x + w / 2, y0: n.y + r + gap, y1: n.y + r + gap + h });
      });
    }
    host.__fg = G; // test hook: the drag check reads node positions
    G.d3Force("charge").strength(-90); G.d3Force("link").distance(60).strength(0.3);
    let ns = [];
    const home = (a) => ns.forEach((n) => { if (n.fx != null || cal?.hot) return; n.vx += ((n.hx ?? 0) - n.x) * a * 0.25; n.vy += ((n.hy ?? 0) - n.y) * a * 0.25; });
    home.initialize = (n) => { ns = n; };
    G.d3Force("home", home);
    // ponytail: O(n^2) spacing pass, fine for a few hundred nodes; swap for d3.forceCollide if graphs grow
    G.d3Force("collide", () => { for (let i = 0; i < ns.length; i++) for (let j = i + 1; j < ns.length; j++) { const a = ns[i], b = ns[j], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1; if (d >= 80) continue; const k = ((80 - d) / d) * 0.5; const wa = a.__w ?? 1, wb = b.__w ?? 1; if (a.fx == null) { a.x -= dx * k * wa; a.y -= dy * k * wa; } if (b.fx == null) { b.x += dx * k * wb; b.y += dy * k * wb; } } });
    host.addEventListener("wheel", (e) => { if (!(e.ctrlKey || e.metaKey)) return; e.preventDefault(); G.zoom(Math.max(0.2, Math.min(6, G.zoom() * Math.exp(-e.deltaY * 0.01))), 0); }, { passive: false });
    cal = calm(G, { live: true, settle: () => { if (!fitted) { fitted = true; opts.single ? fitSel() : G.zoomToFit(400, PAD); } animate(); } });
    new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; animate(); }).observe(host);
    size();
    G.graphData({ nodes: [...nodes.values()], links });
  }
  const selCaption = () => { const f = cx.byId.get(sel()); return f ? [`Selected: ${f.title} (${TIER_LABEL[f.tier]}). `, el("button", { type: "button", class: "link", onClick: () => cx.showFinding(f.id) }, "Show in Correlated Findings")] : []; };
  return {
    node: card.node, setMode,
    show() { if (mode === "flow") { requestAnimationFrame(drawStrip); } else { ensure(); G.resumeAnimation(); size(); if (!fitted) fit(); } caption.replaceChildren(...selCaption()); },
    hide() { G?.pauseAnimation(); tipHide(); },
    // a filter or selection changed: repaint only, the layout is never re-run
    refresh() { if (mode === "flow") { const l = list(); if (!l.some((f) => f.id === flowId)) flowId = sel() ?? l[0]?.id; drawStrip(); } else { animate(); } caption.replaceChildren(...selCaption()); },
  };
}
