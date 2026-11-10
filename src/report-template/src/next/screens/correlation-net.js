// Correlation network: every finding's chain in one force graph; dragged nodes stay put, double-click releases, hover tips, click selects.
import ForceGraph from "force-graph";
import { el, vizCard, tipShow, tipHide, cssv, TIER_LABEL, sevPill } from "./evkit.js";
import { leaf, minOf } from "../../modules/correlation-ui.js";
import { ICON_PATHS, itemRows } from "../../modules/correlation-flow.js";

const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;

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

  const host = el("div", { class: "cor-graph" });
  const caption = el("p", { class: "cor-note", style: "margin:var(--s3) 0 0" });
  let G = null, hov = null, last = { clientX: 0, clientY: 0 }, lastClick = { n: null, t: 0 }, fitted = false, C = {};
  const card = vizCard({
    title: "Network of linked items", sub: "Every finding's chain in one picture: files, programs, addresses and accounts, joined by what the records share. Drag a node and it stays; double-click to release.",
    onZoom: (f) => G?.zoom(G.zoom() * f, 250), onReset: () => { G?.d3ReheatSimulation(); fit(); },
    extraTools: [el("button", { type: "button", class: "txt", title: "Release every dragged node", "aria-label": "Release every dragged node", onClick: () => { G?.graphData().nodes.forEach((n) => { n.fx = n.fy = undefined; }); G?.d3ReheatSimulation(); } }, "Unpin")],
    onExpand: () => { size(); setTimeout(fit, 120); },
  });
  card.body.append(host);
  card.node.appendChild(caption);
  card.node.querySelector(".ev-body").style.overflow = "hidden";

  const sel = () => cx.state.sel, vis = (n) => [...n.fs].some((id) => cx.visible(cx.byId.get(id)));
  const tier = (id) => cx.byId.get(id)?.tier;
  const sevCol = (id) => cssv(`--sev-${tier(id) ?? "low"}`);
  const fit = () => setTimeout(() => G?.zoomToFit(300, 70), 60);
  const size = () => G?.width(host.clientWidth).height(host.clientHeight);
  const tipFor = (n, e) => (n.kind === "account" ? tipShow(e, n.label, [["Type", "Account"], ["In findings", [...n.fs].map((id) => cx.byId.get(id)?.shortName).join(", ")]]) : tipShow(e, n.label, itemRows(findings, n.id), n.fs.has(sel()) ? sevCol(sel()) : null));
  const ICON = Object.fromEntries(Object.entries(ICON_PATHS).map(([k, d]) => [k, new Path2D(d)]));
  host.addEventListener("pointermove", (e) => { last = e; if (hov) tipFor(hov, e); });
  host.addEventListener("pointerleave", tipHide);

  function ensure() {
    if (G) return;
    const still = reduced();
    G = new ForceGraph(host).backgroundColor("rgba(0,0,0,0)").graphData({ nodes: [...nodes.values()], links })
      .nodeRelSize(9).autoPauseRedraw(still).enableZoomInteraction(false).cooldownTicks(160).nodeLabel(() => "").linkLabel(() => "")
      .onEngineStop(() => { if (!fitted) { fitted = true; G.zoomToFit(400, 70); } })
      .onNodeDragEnd((n) => { n.fx = n.x; n.fy = n.y; })
      .onNodeClick((n) => {
        const now = performance.now(), dbl = lastClick.n === n && now - lastClick.t < 400;
        lastClick = { n, t: now };
        if (dbl && n.fx != null) { n.fx = n.fy = undefined; G.d3ReheatSimulation(); return; }
        const id = [...n.fs].sort((a, b) => cx.byId.get(a).index - cx.byId.get(b).index)[0];
        if (!n.fs.has(sel())) cx.select(id, { stay: true });
        caption.replaceChildren(...selCaption());
      })
      .onNodeHover((n) => { hov = n; host.style.cursor = n ? "pointer" : ""; if (n) tipFor(n, last); else tipHide(); })
      .onRenderFramePre(() => { C = { tint: cssv("--tint"), l1: cssv("--label-1"), l2: cssv("--label-2"), l3: cssv("--label-3"), bg: cssv("--canvas"), data: cssv("--data") }; })
      .linkCanvasObjectMode(() => "replace")
      .linkCanvasObject((l, g, s) => {
        const on = l.f === sel(), shown = cx.visible(cx.byId.get(l.f)), a = l.source, b = l.target;
        const dx = b.x - a.x, dy = b.y - a.y, len = Math.hypot(dx, dy) || 1, ux = dx / len, uy = dy / len, r = 11;
        g.globalAlpha = (shown ? 1 : 0.08) * (on ? 1 : 0.45); g.lineCap = "round"; g.strokeStyle = on ? C.tint : C.data; g.lineWidth = (on ? 1.8 : 1) / s;
        g.beginPath(); g.moveTo(a.x + ux * r, a.y + uy * r); g.lineTo(b.x - ux * r, b.y - uy * r); g.stroke();
        if (on && len > 2 * r) { g.font = `${10 / s}px sans-serif`; g.fillStyle = C.l2; g.textAlign = "center"; g.fillText(l.verb, (a.x + b.x) / 2, (a.y + b.y) / 2 - 5 / s); }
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
    const home = (a) => ns.forEach((n) => { n.vx += ((n.hx ?? 0) - n.x) * a * 0.25; n.vy += ((n.hy ?? 0) - n.y) * a * 0.25; });
    home.initialize = (n) => { ns = n; };
    G.d3Force("home", home);
    // ponytail: O(n^2) spacing pass, fine for a few hundred nodes; swap for d3.forceCollide if graphs grow
    G.d3Force("collide", () => { for (let i = 0; i < ns.length; i++) for (let j = i + 1; j < ns.length; j++) { const a = ns[i], b = ns[j], dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1; if (d >= 80) continue; const k = ((80 - d) / d) * 0.5; if (a.fx == null) { a.x -= dx * k; a.y -= dy * k; } if (b.fx == null) { b.x += dx * k; b.y += dy * k; } } });
    host.addEventListener("wheel", (e) => { if (!e.ctrlKey) return; e.preventDefault(); G.zoom(Math.max(0.2, Math.min(6, G.zoom() * Math.exp(-e.deltaY * 0.01))), 0); }, { passive: false });
  }
  const selCaption = () => { const f = cx.byId.get(sel()); return f ? [`Selected: ${f.title} (${TIER_LABEL[f.tier]}). `, el("button", { type: "button", class: "link", onClick: () => cx.showFinding(f.id) }, "Show it in the findings list")] : []; };
  return {
    node: card.node,
    show() { ensure(); G.resumeAnimation(); size(); if (!fitted) fit(); caption.replaceChildren(...selCaption()); },
    hide() { G?.pauseAnimation(); tipHide(); },
    refresh() { G?.graphData(G.graphData()); caption.replaceChildren(...selCaption()); },
  };
}
