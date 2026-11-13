// Call network: ONE model (people, channel nodes, links) drawn two ways, Flow (left to right) or Ego (owner in the centre).
// A channel is its own node; a person is linked to every channel they called on. Dragged nodes stay pinned where they are dropped
// (same drag-end pin and double-click release as the correlation graph). force-graph is loaded on first show, like correlation-graph.
import { h, Card, stats, tip, openPerson, chName, chCanvas, dur, N, clip, theme, sum, personRows } from "./phone-viz-kit.js";
import { showTip, hideTip, onPinch, reducedMotion } from "./correlation-ui.js";
import { onThemeChange } from "./theme.js";
import { FONT_STACK } from "./font.js";

const st = { mode: "flow", min: 1, q: "", sel: null, hov: null, pins: { flow: new Map(), ego: new Map() } };
let G = null, host, hdrs, card, F, M, ds, nodes = [], links = [], cols = [], fitted = false, lastEv = { clientX: 0, clientY: 0 }, lastClick = { n: null, t: 0 }, loading = false;
const rad = (t) => 3.5 + Math.sqrt(t) * 1.05, crad = (t) => 15 + Math.sqrt(t) * 0.75;

/** The model: filters in, people and channel totals out. Identical for both views. */
export function netModel(data, okE, min) {
  const per = new Map();
  for (const e of data.CALLS) {
    if (!okE(e)) continue;
    let o = per.get(e.p);
    if (!o) { o = { p: e.p, t: 0, ch: {}, i: 0, o: 0, m: 0, talk: 0 }; per.set(e.p, o); }
    o.t++; o.ch[e.ch] = (o.ch[e.ch] || 0) + 1;
    if (e.d === 0) o.i++; else if (e.d === 1) o.o++; else o.m++;
    o.talk += e.u;
  }
  const people = [...per.values()].filter((o) => o.t >= min), cs = new Map();
  people.forEach((o) => { for (const c in o.ch) cs.set(+c, (cs.get(+c) || 0) + o.ch[c]); });
  return { people, chs: [...cs].map(([c, n]) => ({ c, n })).sort((a, b) => b.n - a.n), total: people.reduce((a, o) => a + o.t, 0) };
}
const primary = (o) => +Object.entries(o.ch).sort((a, b) => b[1] - a[1])[0][0];

const TIERS = [["Inner circle", "20+ calls", (t) => t >= 20], ["Regular", "10 to 19", (t) => t >= 10 && t < 20], ["Occasional", "3 to 9", (t) => t >= 3 && t < 10], ["One-offs", "1 or 2", (t) => t < 3]];
function place(list, col, ci) {
  const R = 22, SX = 44, SY = 28, ns = Math.min(6, Math.ceil(list.length / R) || 1), mr = Math.max(5, ...list.map((n) => n.r)), sx = Math.max(SX, mr * 2 + 14), rows = [];
  for (let i = 0; i < list.length; i += ns) { const g = list.slice(i, i + ns); rows.push({ g, h: Math.max(SY, Math.max(...g.map((n) => n.r)) * 2 + 8) }); }
  let y = -rows.reduce((a, r) => a + r.h, 0) / 2;
  rows.forEach((r, ri) => { r.g.forEach((n, k) => { const sc = ns - 1 - k; n.col = ci; n.tx = col.x + (sc - (ns - 1) / 2) * sx; n.ty = y + r.h / 2; n.lab = sc === ns - 1 && ri < 12; n.lr = ri; n.rh = r.h; }); y += r.h; });
  col.half = ((ns - 1) * sx) / 2;
}
function layoutFlow(ch, pe) {
  cols = [{ label: "Phone owner", x: 0, half: 0 }, { label: "Channels", noun: "channels", x: 210, half: 0, n: ch.length }];
  const gy = Math.max(78, 2 * Math.max(...ch.map((c) => c.r), 0) + 26);
  ch.forEach((c, i) => { c.tx = 210; c.ty = (i - (ch.length - 1) / 2) * gy; });
  const rank = new Map(ch.map((c, i) => [c.ch, i]));
  let x = 210;
  TIERS.forEach(([label, sub, f], ti) => {
    const l = pe.filter((n) => f(n.o.t)).sort((a, b) => rank.get(primary(a.o)) - rank.get(primary(b.o)) || b.o.t - a.o.t);
    if (!l.length) return;
    const col = { label, sub, x: 0, half: 0, n: l.length };
    place(l, col, ti + 2);
    col.x = x + (cols.length > 2 ? cols[cols.length - 1].half : 0) + 170 + col.half; x = col.x; cols.push(col);
    l.forEach((n) => { n.tx += col.x; });
  });
  return cols;
}
function layoutEgo(ch, pe) {
  cols = [];
  const nc = ch.length, RC = 110 + 14 * nc, sector = ((2 * Math.PI) / Math.max(nc, 1)) * 0.9, Kk = (2 * 430) / sector, rho0 = RC + 70, ang = new Map();
  ch.forEach((c, i) => { const a = -Math.PI / 2 + (2 * Math.PI * i) / nc; ang.set(c.ch, a); c.tx = Math.cos(a) * RC; c.ty = Math.sin(a) * RC; });
  const by = new Map();
  pe.forEach((n) => { const k = primary(n.o); if (!by.has(k)) by.set(k, []); by.get(k).push(n); });
  by.forEach((l, k) => l.sort((a, b) => b.o.t - a.o.t).forEach((n, j) => {
    const rho = Math.sqrt(rho0 * rho0 + j * Kk), th = ang.get(k) + (((j * 0.6180339887) % 1) - 0.5) * sector;
    n.tx = Math.cos(th) * rho; n.ty = Math.sin(th) * rho; n.lab = n.o.t >= 15;
  }));
  return cols;
}

/** The graph both layouts draw: nodes and links come from the ONE model, only the positions differ. */
export function graphOf(data, okE, min, mode) {
  const model = netModel(data, okE, min);
  const me = { id: "me", hub: 1, fx: 0, fy: 0, x: 0, y: 0, tx: 0, ty: 0, r: 18 };
  const ch = model.chs.map((c) => ({ id: `c${c.c}`, ch: c.c, tot: c.n, r: crad(c.n) })), pe = model.people.map((o) => ({ id: `p${o.p}`, p: o.p, o, r: rad(o.t) }));
  const colsOut = (mode === "flow" ? layoutFlow : layoutEgo)(ch, pe);
  const ns = [me, ...ch, ...pe], ls = [];
  ch.forEach((c) => ls.push({ source: "me", target: c.id, n: c.tot, kind: "mc", ch: c.ch }));
  pe.forEach((n) => Object.entries(n.o.ch).forEach(([c, v]) => ls.push({ source: `c${c}`, target: n.id, n: v, kind: "cp", ch: +c })));
  return { M: model, nodes: ns, links: ls, cols: colsOut };
}

function build() {
  if (!G) return;
  const pins = st.pins[st.mode];
  ({ M, nodes, links, cols } = graphOf(ds, F.okE, st.min, st.mode));
  nodes.forEach((n) => {
    if (n.hub) return;
    const pn = pins.get(n.id);
    if (pn) { n.x = n.fx = pn.x; n.y = n.fy = pn.y; } else { n.x = n.tx + (Math.random() - 0.5) * 30; n.y = n.ty + (Math.random() - 0.5) * 30; }
    n.vx = n.vy = 0;
  });
  if (st.mode === "flow") { const lx = Math.max(...cols.map((c) => c.x + c.half)); nodes.push({ id: "ghost", ghost: 1, x: lx + 190, y: 0, fx: lx + 190, fy: 0, r: 1 }); }
  if (st.sel && !nodes.some((n) => n.id === st.sel)) st.sel = null;
  fitted = false;
  G.graphData({ nodes, links }); G.d3ReheatSimulation();
  card.head.replaceChildren(stats([[M.people.length, "people"], [M.chs.length, "channels"], [N(M.total), "calls shown"]]));
  hdrsSig = null; hdrsUpdate();
}
const activeId = () => (st.sel != null ? st.sel : st.hov);
function hot(l) {
  const a = activeId();
  if (a == null) return false;
  const s = l.source.id, t = l.target.id;
  if (s === a || t === a) return true;
  if (a[0] === "p") { const o = nodes.find((n) => n.id === a)?.o; return !!o && l.kind === "mc" && o.ch[l.ch] != null; }
  return false;
}
function bez(l) { const a = l.source, b = l.target, sx = a.x + (a.r || 15) + 2, ex = b.x - (b.r || 5) - 2, dx = (ex - sx) * 0.5; return [sx, a.y, sx + dx, a.y, ex - dx, b.y, ex, b.y]; }
let hdrsSig = null;
function hdrsUpdate() {
  if (!hdrs || !G) return;
  const w = host.clientWidth, items = st.mode !== "flow" ? [] : cols.map((c) => ({ c, x: Math.round(G.graph2ScreenCoords(c.x, 0).x) })).filter(({ x }) => x >= -60 && x <= w + 60);
  const sig = items.map(({ c, x }) => `${c.label}|${x}`).join(";");
  if (sig === hdrsSig) return;
  hdrsSig = sig;
  hdrs.replaceChildren(...items.map(({ c, x }) => h("div", { style: `position:absolute;left:${x}px;top:8px;transform:translateX(-50%);text-align:center;white-space:nowrap;pointer-events:auto`, ...(c.n != null ? tip(c.label, [[c.noun || "people", String(c.n)], ...(c.sub ? [["", c.sub]] : [])]) : {}) }, [
    h("div", { class: "lbl", style: "color:var(--color-text-secondary)" }, c.label),
    c.n != null ? h("div", { style: "font-size:11px;color:var(--color-text-muted)" }, [`${c.n} ${c.noun || "people"}`, c.sub ? [h("br"), c.sub] : null]) : null,
  ])));
}
function chRows(n) {
  const pe = M.people.filter((o) => o.ch[n.ch]), talk = ds.CALLS.filter((e) => e.ch === n.ch && F.okE(e)).reduce((a, e) => a + e.u, 0);
  return [["Calls shown", n.tot], ["People", pe.length], ["Talk time", talk ? dur(talk) : "none"]];
}

async function ensureGraph() {
  if (G || loading) return;
  loading = true;
  const { default: ForceGraph } = await import("force-graph");
  const reduced = reducedMotion();
  host = card.zi.querySelector(".g"); hdrs = card.zi.querySelector(".hd2");
  G = new ForceGraph(host).backgroundColor("rgba(0,0,0,0)").nodeRelSize(1).d3VelocityDecay(0.4).cooldownTime(3500).cooldownTicks(Infinity).warmupTicks(60).nodeLabel(() => "").linkLabel(() => "")
    .autoPauseRedraw(reduced).enableZoomInteraction(false).enableNodeDrag(true)
    .linkCanvasObjectMode(() => "replace")
    .linkCanvasObject((l, g, s) => {
      const hh = hot(l), dim = activeId() != null && !hh, z = Math.max(0.8, Math.min(s, 2));
      g.beginPath();
      if (st.mode === "flow") { const c = bez(l); g.moveTo(c[0], c[1]); g.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]); } else { g.moveTo(l.source.x, l.source.y); g.lineTo(l.target.x, l.target.y); }
      g.strokeStyle = chCanvas(l.ch); g.globalAlpha = hh ? 0.95 : dim ? 0.05 : l.kind === "mc" ? 0.55 : 0.3;
      g.lineWidth = ((hh ? 1.5 : 0.9) * (0.7 + Math.log2(1 + l.n) * (l.kind === "mc" ? 0.28 : 0.38))) / z; g.lineCap = "round"; g.stroke(); g.globalAlpha = 1;
    })
    .nodeCanvasObject((n, g, s) => {
      if (n.ghost) return;
      const TC = theme(), z = Math.min(s, 2.5);
      if (n.hub) {
        g.save(); g.shadowColor = TC.accentCyan; g.shadowBlur = 22; g.beginPath(); g.arc(n.x, n.y, 18, 0, 7); g.fillStyle = TC.accentCyan; g.fill(); g.restore();
        g.fillStyle = TC.bgBase; g.font = `600 11px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText("Owner", n.x, n.y); return;
      }
      if (n.ch != null) {
        const act = n.id === activeId(), a = activeId(); let dim = false;
        if (a != null && !act) dim = a[0] === "p" ? nodes.find((m) => m.id === a).o.ch[n.ch] == null : true;
        g.globalAlpha = dim ? 0.25 : 1;
        if (act) { g.save(); g.shadowColor = TC.accentCyan; g.shadowBlur = 14; g.beginPath(); g.arc(n.x, n.y, n.r + 4, 0, 7); g.strokeStyle = TC.accentCyan; g.lineWidth = 2 / z; g.stroke(); g.restore(); }
        g.beginPath(); g.arc(n.x, n.y, n.r, 0, 7); g.fillStyle = TC.bgBase; g.fill(); g.lineWidth = 4 / z; g.strokeStyle = chCanvas(n.ch); g.stroke();
        g.fillStyle = TC.textPrimary; g.font = `600 ${11 / z}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText(N(n.tot), n.x, n.y);
        g.textBaseline = "top"; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.lineWidth = 3 / z; g.strokeStyle = TC.bgBase; g.lineJoin = "round";
        g.strokeText(chName(n.ch), n.x, n.y + n.r + 4 / z); g.fillStyle = chCanvas(n.ch); g.fillText(chName(n.ch), n.x, n.y + n.r + 4 / z); g.globalAlpha = 1; return;
      }
      const p = ds.PP[n.p], r = n.r, act = n.id === activeId(), m = st.q && (p.l + p.raw).toLowerCase().includes(st.q), dim = st.q && !m;
      g.globalAlpha = dim ? 0.15 : 1;
      if (act || m) { g.save(); g.shadowColor = TC.accentCyan; g.shadowBlur = 14; g.beginPath(); g.arc(n.x, n.y, r + 4, 0, 7); g.strokeStyle = TC.accentCyan; g.lineWidth = 2 / z; g.stroke(); g.restore(); }
      g.lineWidth = 1.6 / z;
      if (p.k === "s") { g.beginPath(); g.arc(n.x, n.y, r, 0, 7); g.fillStyle = TC.textPrimary; g.fill(); }
      else if (p.k === "u") { g.beginPath(); g.arc(n.x, n.y, r, 0, 7); g.fillStyle = TC.bgBase; g.fill(); g.strokeStyle = TC.textSecondary; g.stroke(); }
      else { const q = r * 1.2; g.beginPath(); g.moveTo(n.x, n.y - q); g.lineTo(n.x + q, n.y); g.lineTo(n.x, n.y + q); g.lineTo(n.x - q, n.y); g.closePath(); g.fillStyle = TC.lowSlate; g.fill(); }
      if (n.pinned && performance.now() - n.pinned < 2000) { g.beginPath(); g.arc(n.x + r * 0.75, n.y - r * 0.75, 3 / z + 1, 0, 7); g.fillStyle = TC.accentCyan; g.fill(); }
      const Kk = n.lr == null ? 1 : Math.max(1, Math.ceil(16 / (n.rh * s)));
      if ((st.mode === "flow" ? n.lab && n.lr % Kk === 0 : n.lab && s > 0.55) || act || m || (s > 2.4 && n.o.t >= 3)) {
        const fs = 12 / z; g.font = `${fs}px ${FONT_STACK}`; g.textBaseline = "middle"; const t = clip(p.l, 24); g.lineWidth = 3 / z; g.strokeStyle = TC.bgBase; g.lineJoin = "round";
        if (st.mode === "flow") { g.textAlign = "left"; g.strokeText(t, n.x + r + 8 / z, n.y); g.fillStyle = act || m ? TC.textPrimary : TC.textSecondary; g.fillText(t, n.x + r + 8 / z, n.y); }
        else { g.textAlign = "center"; g.textBaseline = "top"; g.strokeText(t, n.x, n.y + r + 3 / z); g.fillStyle = act || m ? TC.textPrimary : TC.textSecondary; g.fillText(t, n.x, n.y + r + 3 / z); }
      }
      g.globalAlpha = 1;
    })
    .nodePointerAreaPaint((n, c, g) => { if (n.ghost) return; g.fillStyle = c; g.beginPath(); g.arc(n.x, n.y, Math.max(n.r || 8, 7) + 2, 0, 7); g.fill(); })
    .onNodeHover((n) => {
      st.hov = n && !n.ghost && !n.hub ? n.id : null; host.style.cursor = n && !n.hub ? "grab" : "";
      if (n && n.p != null) { card.pinTip = true; showTip(lastEv, ds.PP[n.p].l, personRows(n.p)); }
      else if (n && n.ch != null) { card.pinTip = true; showTip(lastEv, chName(n.ch), chRows(n)); }
      else { card.pinTip = false; hideTip(); }
    })
    .onNodeDrag((n) => { if (n.hub) { n.fx = 0; n.fy = 0; } })
    .onNodeDragEnd((n) => { if (n.hub || n.ghost) return; n.fx = n.x; n.fy = n.y; n.pinned = performance.now(); st.pins[st.mode].set(n.id, { x: n.x, y: n.y }); })
    .onNodeClick((n) => {
      if (n.hub || n.ghost) return;
      const now = performance.now(), dbl = lastClick.n === n && now - lastClick.t < 400;
      lastClick = { n, t: now };
      if (dbl && n.fx != null) { n.fx = n.fy = undefined; st.pins[st.mode].delete(n.id); G.d3ReheatSimulation(); return; }
      if (n.p != null) { st.sel = n.id; openPerson(n.p); } else st.sel = st.sel === n.id ? null : n.id;
    })
    .onBackgroundClick(() => { st.sel = null; })
    .onEngineStop(() => { if (!fitted) { fitted = true; G.zoomToFit(450, 50); } })
    .onRenderFramePost(() => hdrsUpdate());
  host.addEventListener("mousemove", (e) => { lastEv = e; if (st.hov && card.pinTip) { const n = nodes.find((m) => m.id === st.hov); if (n?.p != null) showTip(e, ds.PP[n.p].l, personRows(n.p)); else if (n?.ch != null) showTip(e, chName(n.ch), chRows(n)); } });
  host.addEventListener("mouseleave", () => { card.pinTip = false; hideTip(); });
  onPinch(host, (f, x, y) => zoomAt(f, x, y), { touch: false });
  G.d3Force("center", null); G.d3Force("charge").strength(0); G.d3Force("link").strength(0);
  let ns = [];
  const pull = (a) => { const k = Math.max(a, 0.1); ns.forEach((n) => { if (n.hub || n.fx != null) return; n.vx += (n.tx - n.x) * 0.4 * k; n.vy += (n.ty - n.y) * 0.4 * k; }); };
  pull.initialize = (a) => { ns = a; };
  G.d3Force("pull", pull);
  // ponytail: O(n²) pairwise spacing within 70px columns; fine to a few thousand dots
  const col = (a) => { const L = ns.filter((n) => !n.hub && !n.ghost); for (let i = 0; i < L.length; i++) { const p = L[i]; for (let j = i + 1; j < L.length; j++) { const q = L[j], dx = p.x - q.x; if (Math.abs(dx) > 70) continue; const dy = p.y - q.y, d = Math.hypot(dx, dy) || 0.5, m = (p.r || 8) + (q.r || 8) + 3; if (d < m) { const f = ((m - d) / d) * 0.12 * Math.max(a, 0.15); if (p.fx == null) { p.vx += dx * f; p.vy += dy * f; } if (q.fx == null) { q.vx -= dx * f; q.vy -= dy * f; } } } } };
  col.initialize = (a) => { ns = a; };
  G.d3Force("collide", col);
  new ResizeObserver(() => { if (host.clientWidth) G.width(host.clientWidth).height(host.clientHeight); }).observe(host);
  onThemeChange(() => { if (card.vis()) G.resumeAnimation?.(); });
  loading = false;
  G.width(host.clientWidth).height(host.clientHeight);
  build();
  // test hook: both layouts read the same model
  window.__phoneNet = { G, st, get nodes() { return G.graphData().nodes; }, get links() { return G.graphData().links; }, setMode: (m) => card.el.querySelector(`[data-m=${m}]`).click(),
    summary() {
      const ns2 = G.graphData().nodes, ls = G.graphData().links;
      return { mode: st.mode, ids: ns2.filter((n) => !n.ghost).map((n) => n.id).sort(), people: ns2.filter((n) => n.p != null).length, channels: ns2.filter((n) => n.ch != null).map((n) => chName(n.ch)).sort(),
        callsViaPeople: sum(ls.filter((l) => l.kind === "cp").map((l) => l.n)), callsViaOwner: sum(ls.filter((l) => l.kind === "mc").map((l) => l.n)), links: ls.length,
        perPerson: Object.fromEntries(ns2.filter((n) => n.p != null).map((n) => [n.id, n.o.t])) };
    }, card };
}
function zoomAt(f, cx, cy) {
  const r = host.getBoundingClientRect(), sx = cx - r.left, sy = cy - r.top, p = G.screen2GraphCoords(sx, sy), k = Math.max(0.2, Math.min(8, G.zoom() * f));
  G.zoom(k, 0); G.centerAt(p.x - (sx - r.width / 2) / k, p.y - (sy - r.height / 2) / k, 0);
}

export function renderPhoneNetwork(container, dataset) {
  ds = dataset;
  container.replaceChildren(h("div", { class: "pv" }, [h("h1", { class: "text-[24px] font-semibold text-text-primary" }, "Call network"),
    h("p", { class: "sub1" }, "Calls only. Each channel is its own circle; each person is linked to the channels they called on. Flow and Ego draw the same people, the same call counts and the same filters."), h("div", { id: "pv-nc" })]));
  const seg = h("span", { class: "seg", role: "group", "aria-label": "Network view" }, [["flow", "Flow"], ["ego", "Ego"]].map(([m, l]) => h("button", { type: "button", "data-m": m, "aria-pressed": String(m === st.mode), onClick: (e) => {
    st.mode = m; seg.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === e.currentTarget))); st.sel = null; build();
  } }, l)));
  const mv = h("b", { class: "mv" }, "1");
  card = Card(container.querySelector("#pv-nc"), { title: "Call network", sub: "Drag a dot and it stays where you drop it (double-click a dot to release it). Hover a name for details, click it to open the panel. + and − zoom, drag the background to pan.", mode: "graph", fill: true,
    tools: [h("button", { type: "button", "data-a": "unpin", onClick: () => { st.pins[st.mode].clear(); nodes.forEach((n) => { if (!n.hub && !n.ghost) n.fx = n.fy = undefined; }); G?.d3ReheatSimulation(); } }, "Unpin all"),
      h("button", { type: "button", "data-a": "relayout", onClick: () => { st.pins[st.mode].clear(); build(); } }, "Re-layout")],
    ctrl: [seg, h("label", { class: "fd" }, ["At least ", mv, " calls ", h("input", { type: "range", class: "mn", min: 1, max: 20, value: 1, "aria-label": "Minimum calls", onInput: (e) => { st.min = +e.target.value; mv.textContent = e.target.value; st.sel = null; build(); } })]),
      h("input", { type: "search", class: "sq cor-input", placeholder: "Find a person", "aria-label": "Find a person", style: "margin-left:auto", onInput: (e) => { st.q = e.target.value.trim().toLowerCase(); } })],
    flt: { date: 1, ch: ds.CH, sv: 1, b3: 1, dir: 1 }, onFilter: () => { st.sel = null; build(); },
    zoom: (f) => G && G.zoom(G.zoom() * f, 250), reset: () => { fitted = true; G?.zoomToFit(300, 50); },
    onLayout: () => { if (!G) return; G.width(host.clientWidth).height(host.clientHeight); setTimeout(() => G.zoomToFit(300, 50), 200); } });
  F = card.F;
  card.zi.replaceChildren(h("div", { class: "gw", style: "position:relative;height:100%;overflow:hidden;border-radius:10px" }, [
    h("div", { class: "hd2", style: "position:absolute;inset:0 0 auto 0;height:44px;pointer-events:none;z-index:2" }),
    h("div", { class: "g", style: "position:absolute;inset:0" }),
    h("div", { class: "leg glg" }, [...ds.CH.map((k) => h("span", {}, [h("i", { class: "dot" }), k])),
      h("span", { class: "sh" }, [h("i", { class: "dot", style: "background:var(--color-text-primary)" }), "saved"]),
      h("span", { class: "sh" }, [h("i", { class: "dot", style: "border:2px solid var(--color-text-secondary)" }), "not saved"]),
      h("span", { class: "sh" }, [h("i", { class: "dot", style: "background:var(--color-low-slate);border-radius:2px;transform:rotate(45deg) scale(.85)" }), "alphanumeric"])]),
  ]));
  paintLegend();
  onThemeChange(paintLegend);
  return {
    async show() { await ensureGraph(); G.resumeAnimation(); if (!M) build(); setTimeout(() => { G.width(host.clientWidth).height(host.clientHeight); if (!fitted) G.zoomToFit(300, 50); }, 60); },
    hide() { G?.pauseAnimation(); },
    card,
  };
}
// the legend dots use the channel colours as inline values so they follow the theme
function paintLegend() {
  card.zi.querySelectorAll(".glg .dot").forEach((d, i) => { if (i < ds.CH.length) d.style.background = chCanvas(i); });
}
