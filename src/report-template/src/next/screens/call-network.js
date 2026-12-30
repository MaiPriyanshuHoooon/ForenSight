// Call Network: phone owner, channels, then people. Frequent contacts are drawn; smaller groups collapse into one node until opened.
import { loading } from "../shell/motion.js";
import ForceGraph from "force-graph";
import { el, clear, chip, vizCard, tipShow, tipHide, rgbVar, SERIES, fmt, emptyState } from "./evkit.js";
import { load, filters, pageHead, tiles, personRows, openCalls, openPerson, sum } from "./calls.js";
import { calm, reduced, flowChevrons } from "./graph-calm.js";
import { FONT_STACK } from "../../modules/font.js";
import "./dossier.css";

const clip = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
const nCalls = (n) => `${fmt(n)} call${n === 1 ? "" : "s"}`;
// groups by calls per person; the first is always drawn, the rest collapse until opened
const GROUPS = [{ key: "f", name: "Frequent Contacts", sub: "10 or more calls", ok: (t) => t >= 10 }, { key: "o", name: "Occasional Contacts", sub: "3 to 9 calls", ok: (t) => t >= 3 && t < 10 }, { key: "x", name: "One-Off Contacts", sub: "1 or 2 calls", ok: (t) => t < 3 }];

export function mount(host, app) {
  let alive = true, G = null, cal = null, ro = null, io = null, onScreen = true, printing = false, animating = false;
  const bp = () => { printing = true; animate(); }, ap = () => { printing = false; animate(); };
  // edges flow continuously; paused off screen, in print and under reduced motion
  const animate = () => { const want = onScreen && !printing && !reduced(); if (G && want !== animating) { animating = want; G.autoPauseRedraw(!want); } cal?.redraw(); };
  clear(host);
  host.appendChild(loading("Loading call network…"));
  load(app).then((ds) => {
    if (!alive) return;
    clear(host);
    if (ds.empty || !ds.CALLS.length) { host.append(pageHead("Call Network", "").node, emptyState(ds.empty ? "No calls or messages recorded." : "No calls recorded.")); return; }
    const st = { min: 1, q: "", hov: null, sel: null, open: new Set(), pins: new Map() };
    let cols = [], hdrsSig = null, nodes = [], links = [], fitted = false, last = { clientX: 0, clientY: 0 }, C = {}, adj = new Map(), shown = [];
    const chName = (i) => (i === ds.SMS ? "SMS" : ds.CH[i]), chCol = (i) => rgbVar(SERIES[i % SERIES.length]);
    const hdrs = el("div", { class: "hd2" }), gh = el("div", { class: "dev-net", style: "height:700px" }), stat = el("div", {}), tierBar = el("div", { class: "ev-ctrl", style: "margin:0 0 var(--s3)" });
    const f = filters(ds, () => build()), mv = el("b", {}, "1");
    const card = vizCard({ title: "Call Network",
      onZoom: (z) => G?.zoom(G.zoom() * z, 250), onReset: () => { st.pins.clear(); st.sel = null; nodes.forEach((n) => { if (!n.hub && !n.ghost) { n.fx = n.fy = undefined; n.__auto = false; } }); fitted = false; cal?.relayout(); }, onExpand: () => setTimeout(() => { G?.width(gh.clientWidth).height(gh.clientHeight); G?.zoomToFit(300, 70); }, 120),
      ctrl: [el("label", { class: "ev-date" }, ["Minimum ", mv, " calls", el("input", { type: "range", min: 1, max: 20, value: 1, "aria-label": "Minimum calls", style: "width:140px", onInput: (e) => { st.min = +e.target.value; mv.textContent = e.target.value; build(); } })]),
        el("input", { type: "search", class: "ev-select", placeholder: "Find a Person", "aria-label": "Find a person", style: "margin-left:auto", onInput: (e) => { st.q = e.target.value.trim().toLowerCase(); build(true); } })] });
    card.body.append(tierBar, gh); card.body.style.overflow = "hidden";
    card.node.appendChild(el("div", { class: "ev-leg" }, [...[...ds.CH, "SMS"].map((k, i) => el("span", {}, [el("i", { style: `background:var(${SERIES[i % SERIES.length]})` }), k])), el("span", {}, [el("i", { style: "background:var(--label-1)" }), "Saved contact"]), el("span", {}, [el("i", { style: "border:2px solid var(--label-2)" }), "Not in contacts"])]));
    const primary = (o) => +Object.entries(o.ch).sort((a, b) => b[1] - a[1])[0][0];

    // a block of people in rows of up to `per`, busiest nearest the channels; returns its height
    const place = (list, x0, y0, per, wide) => {
      const SX = wide ? 215 : 44, sx = Math.max(SX, Math.max(5, ...list.map((n) => n.r)) * 2 + 14), rows = [];
      for (let i = 0; i < list.length; i += per) { const g = list.slice(i, i + per); rows.push({ g, h: Math.max(28, Math.max(...g.map((n) => n.r)) * 2 + 8) }); }
      let y = y0; rows.forEach((r, ri) => { r.g.forEach((n, k) => { n.tx = x0 + (per - 1 - k - (per - 1) / 2) * sx; n.ty = y + r.h / 2; n.lab = per === 1 || wide || k === 0; n.lr = ri; n.rh = r.h; }); y += r.h; });
      return { h: y - y0, w: (per - 1) * sx };
    };
    function layout(ch, pe, agg) {
      cols = [{ label: "Phone Owner", x: 0 }, { label: "Channels", x: 280, n: `${ch.length} channels` }];
      const gy = Math.max(78, 2 * Math.max(...ch.map((c) => c.r), 0) + 26), rank = new Map(ch.map((c, i) => [c.ch, i]));
      ch.forEach((c, i) => { c.tx = 280; c.ty = (i - (ch.length - 1) / 2) * gy; });
      const fq = pe.filter((n) => n.g === "f").sort((a, b) => b.o.t - a.o.t), per = fq.length > 40 ? 2 : 1, x = 280 + 360, cx = x + (per > 1 ? 107 : 0) + 6, shut = GROUPS.slice(1).map((g) => agg.get(g.key)).filter(Boolean);
      // people first, busiest at the top; collapsed groups sit under the last row so no line crosses a name
      const b = fq.length ? place(fq, 0, 0, per, per > 1) : { h: 0, w: 0 };
      fq.forEach((n) => { n.tx += cx; });
      let y = b.h + (fq.length ? 40 : 0);
      shut.forEach((g) => { g.tx = cx; g.ty = y + g.r; y += g.r * 2 + 34; });
      const sh = -(y - (shut.length ? 34 : 0)) / 2;
      fq.forEach((n) => { n.ty += sh; }); shut.forEach((g) => { g.ty += sh; });
      if (fq.length || shut.length) cols.push({ label: GROUPS[0].name, x: cx, n: `${fq.length} ${fq.length === 1 ? "person" : "people"}`, sub: GROUPS[0].sub });
      const rest = GROUPS.slice(1).filter((g) => pe.some((n) => n.g === g.key)), ox = cx + 440;
      if (rest.length) {
        const parts = rest.map((g) => { const l = pe.filter((n) => n.g === g.key).sort((a, b) => b.o.t - a.o.t), per2 = Math.min(6, Math.ceil(l.length / 22) || 1); return { l, per2 }; });
        let yy = 0; const hs = parts.map((p) => { const bb = place(p.l, 0, yy, p.per2); yy += bb.h + 28; return bb; }), w = Math.max(...hs.map((h) => h.w)), off = -(yy - 28) / 2;
        parts.forEach((p) => p.l.forEach((n) => { n.tx += ox + w / 2; n.ty += off; }));
        cols.push({ label: "Other Contacts", x: ox + w / 2, n: `${sum(parts.map((p) => p.l.length))} people`, sub: rest.map((g) => g.sub).join(" and ") });
      }
    }
    const bez = (l) => { const a = l.source, b = l.target, sx = a.x + (a.r || 15) + 2, ex = b.x - (b.r || 5) - 2, dx = (ex - sx) * 0.5; return [sx, a.y, sx + dx, a.y, ex - dx, b.y, ex, b.y]; };
    const hdrsUpdate = () => {
      if (!G) return;
      const w = gh.clientWidth, items = cols.map((c) => ({ c, x: Math.round(G.graph2ScreenCoords(c.x, 0).x) })).filter(({ x }) => x >= -60 && x <= w + 60), sig = items.map(({ c, x }) => `${c.label}|${x}`).join(";");
      if (sig === hdrsSig) return; hdrsSig = sig;
      hdrs.replaceChildren(...items.map(({ c, x }) => el("div", { style: `left:${x}px` }, [el("b", {}, c.label), c.n != null ? el("span", {}, [c.n, c.sub ? [el("br"), c.sub] : null].flat()) : null])));
    };
    const active = () => st.sel ?? st.hov;
    const near = (id) => adj.get(id) ?? new Set();
    function build(fromSearch) {
      const F = f.F, per = new Map();
      for (const e of ds.CALLS) { if (!F.okE(e)) continue; let o = per.get(e.p); if (!o) per.set(e.p, (o = { p: e.p, t: 0, ch: {}, evs: [] })); o.t++; o.ch[e.ch] = (o.ch[e.ch] || 0) + 1; o.evs.push(e); }
      const people = [...per.values()].filter((o) => o.t >= st.min), q = st.q;
      const gOf = (o) => GROUPS.find((g) => g.ok(o.t)).key, mt = (o) => q && (ds.PP[o.p].l + ds.PP[o.p].raw).toLowerCase().includes(q);
      if (fromSearch && q) people.forEach((o) => { if (mt(o)) st.open.add(gOf(o)); });
      const cs = new Map(); people.forEach((o) => { for (const c in o.ch) cs.set(+c, (cs.get(+c) || 0) + o.ch[c]); });
      const chs = [...cs].map(([c, n]) => ({ id: `c${c}`, ch: c, tot: n, r: 15 + Math.sqrt(n) * 0.75 })).sort((a, b) => b.tot - a.tot);
      const pe = [], agg = new Map(), gl = [];
      for (const g of GROUPS) {
        const l = people.filter((o) => gOf(o) === g.key);
        if (!l.length) continue;
        if (g.key === "f" || st.open.has(g.key)) l.forEach((o) => pe.push({ id: `p${o.p}`, p: o.p, o, g: g.key, r: 3.5 + Math.sqrt(o.t) * 1.05, match: mt(o) }));
        else { const ch = {}; l.forEach((o) => { for (const c in o.ch) ch[c] = (ch[c] || 0) + o.ch[c]; }); const tot = sum(l.map((o) => o.t)); agg.set(g.key, { id: `g${g.key}`, grp: g, n: l.length, tot, chs: ch, r: 12 + Math.sqrt(tot) * 0.5, match: l.some(mt) }); }
      }
      layout(chs, pe, agg);
      const me = { id: "me", hub: 1, fx: 0, fy: 0, x: 0, y: 0, tx: 0, ty: 0, r: 30, tot: sum(chs.map((c) => c.tot)) };
      nodes = [me, ...chs, ...pe, ...agg.values()]; links = [];
      { const lx = Math.max(...cols.map((c) => c.x)), ty = Math.min(...nodes.map((n) => (n.ty ?? 0) - (n.r || 0))) - 55; nodes.push({ id: "ghost", ghost: 1, x: lx + 230, y: 0, fx: lx + 230, fy: 0, r: 1 }, { id: "ghost2", ghost: 1, x: 0, y: ty, fx: 0, fy: ty, r: 1 }); } // invisible anchors keep the column headings clear of the dots
      chs.forEach((c) => links.push({ source: "me", target: c.id, n: c.tot, kind: "mc", ch: c.ch }));
      pe.forEach((n) => Object.entries(n.o.ch).forEach(([c, v]) => links.push({ source: `c${c}`, target: n.id, n: v, kind: "cp", ch: +c })));
      agg.forEach((a) => Object.entries(a.chs).forEach(([c, v]) => links.push({ source: `c${c}`, target: a.id, n: v, kind: "ca", ch: +c })));
      adj = new Map(); links.forEach((l) => { for (const [a, b] of [[l.source, l.target], [l.target, l.source]]) (adj.get(a) ?? adj.set(a, new Set()).get(a)).add(b); });
      nodes.forEach((n) => { if (n.hub || n.ghost) return; const pn = st.pins.get(n.id); if (pn) { n.x = n.fx = pn.x; n.y = n.fy = pn.y; } else { n.x = n.tx + (Math.random() - 0.5) * 30; n.y = n.ty + (Math.random() - 0.5) * 30; } n.vx = n.vy = 0; });
      if (st.sel && !nodes.some((n) => n.id === st.sel)) st.sel = null;
      shown = people;
      stat.replaceChildren(tiles([[fmt(people.length), people.length === 1 ? "Person" : "People", () => { GROUPS.slice(1).forEach((g) => st.open.add(g.key)); build(); }], [fmt(chs.length), chs.length === 1 ? "Channel" : "Channels"], [fmt(sum(people.map((o) => o.t))), "Calls", () => openCalls(app, people.flatMap((o) => o.evs))]]));
      tierBar.replaceChildren(...GROUPS.slice(1).map((g) => { const n = people.filter((o) => g.ok(o.t)).length; return n ? chip(`${g.name} · ${fmt(n)}`, st.open.has(g.key), (on) => { on ? st.open.add(g.key) : st.open.delete(g.key); build(); }) : null; }).filter(Boolean));
      hdrsSig = null;
      if (G) { fitted = false; G.graphData({ nodes, links }); }
    }
    // frames the node, its channels and the owner, with room on the right for the name
    const zoomTo = (n) => {
      const a = near(n.id), set = nodes.filter((m) => m.id === n.id || a.has(m.id) || m.id === "me"), xs = set.map((m) => m.x), ys = set.map((m) => m.y), w = gh.clientWidth, h = gh.clientHeight;
      const x0 = Math.min(...xs) - 40, x1 = Math.max(...xs) + 200, y0 = Math.min(...ys) - 40, y1 = Math.max(...ys) + 40, k = Math.min(3, (w - 60) / (x1 - x0), (h - 150) / (y1 - y0));
      G.centerAt((x0 + x1) / 2, (y0 + y1) / 2 - 30 / k, 450); G.zoom(k, 450);
    };
    const tipOf = (n) => (n.p != null ? tipShow(last, ds.PP[n.p].l, personRows(ds, n.p)) : n.ch != null ? tipShow(last, chName(n.ch), [["Calls", fmt(n.tot)]]) : n.grp ? tipShow(last, n.grp.name, [["People", fmt(n.n)], ["Calls", fmt(n.tot)], ["Opens", "Click to show people"]]) : tipHide());
    function ensure() {
      if (G) return;
      G = new ForceGraph(gh).backgroundColor("rgba(0,0,0,0)").nodeRelSize(1).d3VelocityDecay(0.4).nodeLabel(() => "").linkLabel(() => "").enableZoomInteraction(false)
        .onRenderFramePre(() => { C = { tint: rgbVar("--tint"), l1: rgbVar("--label-1"), l2: rgbVar("--label-2"), bg: rgbVar("--canvas") }; })
        .linkCanvasObjectMode(() => "replace")
        .linkCanvasObject((l, g, s) => {
          const a = active(), hh = a != null && (l.source.id === a || l.target.id === a), dim = a != null && !hh, z = Math.min(s, 2.5), c = bez(l);
          g.beginPath(); g.moveTo(c[0], c[1]); g.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]); g.strokeStyle = chCol(l.ch); g.globalAlpha = hh ? 0.95 : dim ? 0.05 : l.kind === "cp" ? 0.3 : l.kind === "ca" ? 0.25 : 0.55; g.lineWidth = ((hh ? 1.5 : 0.9) * (0.7 + Math.log2(1 + l.n) * 0.33)) / Math.max(0.8, Math.min(s, 2)); g.lineCap = "round"; g.stroke();
          // chevrons run owner to channel to person; the many small person edges flow only when active or when there are few
          if (!dim && (l.kind === "mc" || hh || links.length <= 120)) { g.globalAlpha = hh ? 1 : 0.8; g.lineWidth = 1.5 / Math.max(0.8, Math.min(s, 2)); flowChevrons(g, l, c, s, { n: l.kind === "mc" ? 3 : 1, seed: (l.index ?? 0) * 0.31, speed: l.kind === "mc" ? 36 : 30, size: 4.5 }); }
          g.globalAlpha = 1;
          if (l.kind === "mc" ? !dim : hh) { const mx = (c[0] + c[6]) / 2, my = (c[1] + c[7]) / 2, t = nCalls(l.n); g.font = `${11 / z}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.lineWidth = 3 / z; g.strokeStyle = C.bg; g.lineJoin = "round"; g.strokeText(t, mx, my); g.fillStyle = chCol(l.ch); g.fillText(t, mx, my); }
        })
        .nodeCanvasObject((n, g, s) => {
          if (n.ghost) return;
          const z = Math.min(s, 2.5), a = active(), dimN = a != null && n.id !== a && !near(a).has(n.id) && !n.hub;
          g.globalAlpha = dimN ? 0.25 : 1;
          if (n.hub) { g.beginPath(); g.arc(n.x, n.y, n.r, 0, 7); g.fillStyle = C.bg; g.fill(); g.lineWidth = 4 / z; g.strokeStyle = C.tint; g.stroke(); g.fillStyle = C.l1; g.font = `600 ${11 / z}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText(fmt(n.tot), n.x, n.y); g.textBaseline = "top"; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.fillStyle = C.tint; g.fillText("Phone Owner", n.x, n.y + n.r + 4 / z); g.globalAlpha = 1; return; }
          if (n.ch != null) { g.beginPath(); g.arc(n.x, n.y, n.r, 0, 7); g.fillStyle = C.bg; g.fill(); g.lineWidth = 4 / z; g.strokeStyle = chCol(n.ch); g.stroke(); g.fillStyle = C.l1; g.font = `600 ${11 / z}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText(fmt(n.tot), n.x, n.y); g.textBaseline = "top"; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.fillStyle = chCol(n.ch); g.fillText(chName(n.ch), n.x, n.y + n.r + 4 / z); g.globalAlpha = 1; return; }
          if (n.grp) {
            g.beginPath(); g.arc(n.x, n.y, n.r, 0, 7); g.fillStyle = C.bg; g.fill(); g.setLineDash([4 / z, 3 / z]); g.lineWidth = 1.6 / z; g.strokeStyle = n.match || n.id === a ? C.tint : C.l2; g.stroke(); g.setLineDash([]);
            g.fillStyle = C.l1; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText(fmt(n.n), n.x, n.y);
            g.textAlign = "left"; g.lineJoin = "round"; g.lineWidth = 7 / z; g.strokeStyle = C.bg; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.strokeText(n.grp.name, n.x + n.r + 8 / z, n.y - 8 / z); g.font = `${11 / z}px ${FONT_STACK}`; g.strokeText(`${n.grp.sub} · ${nCalls(n.tot)}`, n.x + n.r + 8 / z, n.y + 8 / z); g.fillStyle = C.l1; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.fillText(n.grp.name, n.x + n.r + 8 / z, n.y - 8 / z); g.fillStyle = C.l2; g.font = `${11 / z}px ${FONT_STACK}`; g.fillText(`${n.grp.sub} · ${nCalls(n.tot)}`, n.x + n.r + 8 / z, n.y + 8 / z); g.globalAlpha = 1; return;
          }
          const p = ds.PP[n.p], r = n.r, act = n.id === a, m = n.match;
          if (st.q && !m) g.globalAlpha = 0.15; g.lineWidth = 1.6 / z;
          if (act || m) { g.beginPath(); g.arc(n.x, n.y, r + 4, 0, 7); g.strokeStyle = C.tint; g.lineWidth = 2 / z; g.stroke(); g.lineWidth = 1.6 / z; }
          g.beginPath(); g.arc(n.x, n.y, r, 0, 7); if (p.saved) { g.fillStyle = C.l1; g.fill(); } else { g.fillStyle = C.bg; g.fill(); g.strokeStyle = C.l2; g.stroke(); }
          const Kk = n.lr == null ? 1 : Math.max(1, Math.ceil(16 / (n.rh * s)));
          if ((n.lab && n.lr % Kk === 0) || act || m || (s > 2.4 && n.o.t >= 3)) { g.font = `${12 / z}px ${FONT_STACK}`; g.lineWidth = 7 / z; g.strokeStyle = C.bg; g.lineJoin = "round"; const t = `${clip(p.l, 24)} · ${n.o.t}`, tx = n.x + r + 8 / z, ty = n.y; g.textAlign = "left"; g.textBaseline = "middle"; g.strokeText(t, tx, ty); g.fillStyle = act || m ? C.l1 : C.l2; g.fillText(t, tx, ty); }
          g.globalAlpha = 1;
        })
        .nodePointerAreaPaint((n, c, g) => { if (n.ghost) return; g.fillStyle = c; g.beginPath(); g.arc(n.x, n.y, Math.max(n.r || 8, 7) + 2, 0, 7); g.fill(); })
        .onNodeHover((n) => { if (n?.ghost) n = null; st.hov = n && !n.hub ? n.id : null; gh.style.cursor = n && !n.hub ? (n.grp ? "pointer" : "grab") : ""; if (n && !n.hub) tipOf(n); else tipHide(); })
        .onNodeDragEnd((n) => { if (n.hub || n.ghost) return; n.fx = n.x; n.fy = n.y; st.pins.set(n.id, { x: n.x, y: n.y }); })
        .onNodeClick((n) => {
          if (n.hub || n.ghost) return;
          if (n.grp) { st.open.add(n.grp.key); st.sel = null; build(); return; }
          st.sel = st.sel === n.id && n.p == null ? null : n.id;
          if (st.sel) zoomTo(n); else G.zoomToFit(450, 30);
          if (n.p != null) openPerson(app, ds, n.p);
        })
        .onBackgroundClick(() => { st.sel = null; G.zoomToFit(450, 30); })
        .onRenderFramePost(() => hdrsUpdate());
      gh._G = G; // test hook: live node positions
      gh.append(hdrs);
      gh.addEventListener("pointermove", (e) => { last = e; });
      gh.addEventListener("pointerleave", tipHide);
      gh.addEventListener("wheel", (e) => { if (!e.ctrlKey) return; e.preventDefault(); G.zoom(Math.max(0.2, Math.min(8, G.zoom() * Math.exp(-e.deltaY * 0.01))), 0); }, { passive: false });
      G.d3Force("center", null); G.d3Force("charge").strength(0); G.d3Force("link").strength(0);
      let ns = []; const pull = (a) => { const k = Math.max(a, 0.1); ns.forEach((n) => { if (n.hub || n.fx != null) return; n.vx += (n.tx - n.x) * 0.4 * k; n.vy += (n.ty - n.y) * 0.4 * k; }); }; pull.initialize = (a) => { ns = a; }; G.d3Force("pull", pull);
      // ponytail: O(n^2) pairwise spacing, fine to a few thousand dots
      const col = (a) => { for (let i = 0; i < ns.length; i++) { const p = ns[i]; if (p.hub) continue; for (let j = i + 1; j < ns.length; j++) { const q = ns[j]; if (q.hub) continue; const dx = p.x - q.x; if (Math.abs(dx) > 70) continue; const dy = p.y - q.y, d = Math.hypot(dx, dy) || 0.5, m = (p.r || 8) + (q.r || 8) + 3; if (d < m) { const k = ((m - d) / d) * 0.12 * Math.max(a, 0.15); if (p.fx == null) { p.vx += dx * k; p.vy += dy * k; } if (q.fx == null) { q.vx -= dx * k; q.vy -= dy * k; } } } } }; col.initialize = (a) => { ns = a; }; G.d3Force("collide", col);
      ro = new ResizeObserver(() => { if (gh.clientWidth) G.width(gh.clientWidth).height(gh.clientHeight); }); ro.observe(gh);
      G.width(gh.clientWidth).height(gh.clientHeight);
      for (const k of ["onNodeHover", "onNodeClick", "onBackgroundClick"]) { const h = G[k](); G[k]((...a) => { h?.(...a); cal.redraw(); }); }
      cal = calm(G, { live: true, settle: () => { animate(); if (!fitted) { fitted = true; const m = st.q ? nodes.filter((n) => n.match) : []; m.length ? G.zoomToFit(450, 30, (n) => n.match || n.id === "me") : G.zoomToFit(450, 30); } } });
      G.graphData({ nodes, links });
      io = new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; animate(); }); io.observe(gh);
      addEventListener("beforeprint", bp); addEventListener("afterprint", ap); animate();
    }
    const top = [...ds.CALLS.filter(f.F.okE).reduce((m, e) => m.set(e.p, (m.get(e.p) || 0) + 1), new Map())].sort((a, b) => b[1] - a[1])[0];
    const head = pageHead("Call Network", top ? `Busiest contact: ${ds.PP[top[0]].l}, ${nCalls(top[1])}.` : "");
    host.append(head.node, f.node, stat, card.node);
    build();
    requestAnimationFrame(() => { ensure(); G.width(gh.clientWidth).height(gh.clientHeight); });
  }).catch((e) => { clear(host); host.appendChild(emptyState("Unable to load this page.", String(e?.message ?? e))); });
  return { unmount() { alive = false; G?.pauseAnimation(); ro?.disconnect(); io?.disconnect(); removeEventListener("beforeprint", bp); removeEventListener("afterprint", ap); tipHide(); } };
}
