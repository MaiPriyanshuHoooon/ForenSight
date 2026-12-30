// Network map: programs on the left, the addresses they talk to on the right, joined by curved edges that point at the remote end.
// Force graph with a pull to home positions; laid out invisibly then frozen (graph-calm), so a click or drag never re-heats it.
import ForceGraph from "force-graph";
import { mapNodes, hostOf, placeOf, isListen } from "../../modules/correlation-endpoints.js";
import { el, vizCard, tipShow, tipHide, rgbVar, TIER_RANK, plural, seg, chip } from "./evkit.js";
import { clip } from "../../modules/correlation-ui.js";
import { calm, reduced, flowOffset, flowChevrons } from "./graph-calm.js";
import "./graphs.css";
import { FONT_STACK } from "../../modules/font.js";

// raw owner placeholders read as plain names
const shown = (n) => (n === "owner not resolved" ? "Program not identified" : String(n).replace(/^pid (\d+)$/, "Process $1"));
const stateWord = (v) => ({ LISTEN: "Listening", ESTABLISHED: "Connected" })[String(v).toUpperCase()] ?? v;
const portOf = (a) => String(a ?? "").split(":").pop();
const LW = 190, RW = 390, GAP = 90, PAD = 24, COLG = 40, RH = 30, GROUP_GAP = 16, PH = 22;

/** E: buildEndpoints result; flagOf(fact) -> {tier,text}|null; open(fact) opens a record. Returns the card element. */
export function networkMap(E, flagOf, open) {
  const worst = (fs) => fs.map(flagOf).filter(Boolean).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier])[0] ?? null;
  const tipRows = (fs) => [["Connections", fs.length], ["States", [...new Set(fs.map((f) => (f.Fields.state ? stateWord(f.Fields.state) : "—")))].join(", ")], ["Process IDs", [...new Set(fs.map((f) => f.Fields.pid ?? "—"))].join(", ")], ["Protocol", [...new Set(fs.map((f) => f.Fields.protocol ?? "—"))].join(", ")], ["Flag", worst(fs)?.text]];
  const st = { state: "all", flagged: false, q: "" };
  const host = el("div", { class: "gv-host", role: "img", "aria-label": "Programs and the addresses they connect to." });
  const count = el("span", { class: "ev-note c-3 t-subhead num", "aria-live": "polite" });
  const card = vizCard({
    title: "Network Map",
    ctrl: [seg([{ key: "all", label: "All" }, { key: "conn", label: "Connected" }, { key: "listen", label: "Listening" }], "all", (k) => { st.state = k; build(); }, "Connection state").node,
      chip("Flagged Only", false, (on) => { st.flagged = on; build(); }),
      el("input", { type: "search", class: "ev-select", placeholder: "Search programs and addresses", "aria-label": "Search programs and addresses", style: "margin-left:auto;width:240px", onInput: (e) => { st.q = e.target.value.trim().toLowerCase(); build(); } }), count],
    onZoom: (f) => G?.zoom(G.zoom() * f, 250), onReset: () => fit(), onExpand: () => setTimeout(() => { size(); build(); }, 120),
  });
  const empty = el("div", { class: "gv-empty", hidden: "" }, "No connections match these filters.");
  card.body.append(host, empty);
  card.body.style.overflow = "hidden";
  card.node.appendChild(el("div", { class: "ev-leg" }, [el("span", {}, [el("i", { style: "background:var(--tint)" }), "Not flagged"]), ...["medium", "high", "critical"].map((t) => el("span", {}, [el("i", { style: `background:var(--sev-${t})` }), `Flagged ${t[0].toUpperCase()}${t.slice(1)}`])), el("span", {}, [el("i", { style: "background:none;border:1px dashed var(--label-2)" }), "Listening"])]));
  card.node.classList.add("net-map");

  const ac = new AbortController(), sig = { signal: ac.signal }; let io = null, ro = null, dead = false;   // one abort and two disconnects release everything the map listens to
  let G = null, cal = null, nodes = [], links = [], hov = null, last = { clientX: 0, clientY: 0 }, lastW = 0, cols = 0, C = {}, animating = false;
  const size = () => G?.width(host.clientWidth).height(host.clientHeight);
  // fit the whole drawing, pill extents included, with padding on every side
  const fit = () => {
    if (!G || !nodes.length) return;
    const x0 = Math.min(...nodes.map((n) => n.tx - n.w / 2)), x1 = Math.max(...nodes.map((n) => n.tx + n.w / 2)), y0 = Math.min(...nodes.map((n) => n.ty - (n.h ?? PH) / 2)), y1 = Math.max(...nodes.map((n) => n.ty + (n.h ?? PH) / 2));
    const k = Math.max(0.05, Math.min(3, Math.min((host.clientWidth - 48) / (x1 - x0), (host.clientHeight - 48) / (y1 - y0))));
    G.zoom(k, 0); G.centerAt((x0 + x1) / 2, (y0 + y1) / 2, 0);
  };
  // a two-finger scroll moves the map; at its edge, or when it all fits, the page scrolls instead
  const pan = (e) => {
    if (!nodes.length) return;
    const k = G.zoom(), c = G.centerAt(), unit = e.deltaMode === 1 ? 16 : 1, M = 24 / k;
    const step = (at, d, lo, hi, view) => { const a = lo - M + view / 2, b = hi + M - view / 2; return a >= b ? at : Math.max(Math.min(a, at), Math.min(Math.max(b, at), at + (d * unit) / k)); };
    const x = step(c.x, e.deltaX, Math.min(...nodes.map((n) => n.tx - n.w / 2)), Math.max(...nodes.map((n) => n.tx + n.w / 2)), host.clientWidth / k);
    const y = step(c.y, e.deltaY, Math.min(...nodes.map((n) => n.ty - (n.h ?? PH) / 2)), Math.max(...nodes.map((n) => n.ty + (n.h ?? PH) / 2)), host.clientHeight / k);
    if (Math.abs(x - c.x) + Math.abs(y - c.y) < 0.01) return;
    e.preventDefault(); tipHide(); G.centerAt(x, y, 0);
  };
  const colour = (m) => (m ? rgbVar(`--sev-${m.tier}`) : null);
  // edges flow continuously; paused when off screen, in print, or under reduced motion
  let onScreen = true, printing = false;
  const animate = () => { const want = onScreen && !printing && !reduced(); if (want !== animating) { animating = want; G.autoPauseRedraw(!want); } cal.redraw(); };
  addEventListener("beforeprint", () => { printing = true; animate(); }, sig); addEventListener("afterprint", () => { printing = false; animate(); }, sig);
  const ok = (f) => (st.state === "all" || (st.state === "listen") === isListen(f.Fields)) && (!st.flagged || flagOf(f))
    && (!st.q || `${progOf(f)} ${f.Fields.remote_address ?? ""} ${f.Fields.local_address ?? ""}`.toLowerCase().includes(st.q));
  const progOf = (f) => f.Fields.owner_command ?? (f.Fields.pid != null ? `pid ${f.Fields.pid}` : "owner not resolved");

  function model() {
    const groups = [];
    for (const p of mapNodes(E.conns).left) {
      const remotes = [...p.remotes].map(([addr, fs]) => [addr, fs.filter(ok)]).filter(([, fs]) => fs.length), listen = p.listen.filter(ok), facts = p.facts.filter(ok);
      if (facts.length) groups.push({ p, facts, remotes, listen });
    }
    return groups;
  }
  function build() {
    if (!G) return;
    tipHide(); hov = null;
    lastW = host.clientWidth;
    const groups = model(), cw = host.clientWidth || 1000, colW = PAD + LW + GAP + RW + PAD;
    const listenLines = (g) => { const ports = [...new Set(g.listen.map((f) => portOf(f.Fields.local_address)))], out = ["listening"]; for (const x of ports.map((q) => `:${q}`)) { if (out.at(-1).length + x.length > 30) out.push(x); else out[out.length - 1] += ` ${x}`; } return out; };
    const listenRows = (g) => (g.listen.length ? Math.ceil(Math.max(PH, listenLines(g).length * 14 + 8) / RH) : 0);
    const rowsOf = (g) => g.remotes.length + listenRows(g), hOf = (g) => rowsOf(g) * RH + GROUP_GAP;
    // one or two columns, whichever fills the card best; never more than two, so the map stays large
    const totalH = groups.reduce((n, g) => n + hOf(g), 0), maxG = Math.max(0, ...groups.map(hOf)), ch0 = host.clientHeight || 560;
    let bestK = 0;
    cols = 1;
    for (let c = 1; c <= 2; c++) { const k = Math.min(cw / (c * colW + (c - 1) * COLG), ch0 / (totalH / c + maxG)); if (k > bestK) { bestK = k; cols = c; } }
    const share = groups.reduce((n, g) => n + hOf(g), 0) / cols, columns = [[]];
    let used = 0;
    for (const g of groups) { if (used >= share && columns.length < cols) { columns.push([]); used = 0; } columns.at(-1).push(g); used += hOf(g); }
    nodes = []; links = [];
    columns.forEach((cg, ci) => {
      const x0 = ci * (colW + COLG) + PAD;
      let y = 0;
      for (const g of cg) {
        const n = rowsOf(g), prog = { id: `p|${g.p.name}`, kind: "prog", label: clip(shown(g.p.name), 26), full: shown(g.p.name), fs: g.facts, w: LW, tx: x0 + LW / 2, ty: y + (n * RH) / 2, m: worst(g.facts) };
        nodes.push(prog);
        const tgt = g.remotes.map(([addr, fs], i) => ({ id: `r|${g.p.name}|${addr}`, kind: "remote", label: clip(addr, 60), sub: placeOf(hostOf(addr)), full: addr, fs, w: RW, ty: y + (i + 0.5) * RH }));
        if (g.listen.length) {
          const lines = listenLines(g), lh = Math.max(PH, lines.length * 14 + 8), ports = [...new Set(g.listen.map((f) => portOf(f.Fields.local_address)))];
          tgt.push({ id: `l|${g.p.name}`, kind: "listen", label: lines[0], lines, h: lh, full: `${shown(g.p.name)} listening on ${ports.map((x) => `:${x}`).join(" ")}`, fs: g.listen, w: RW, ty: y + g.remotes.length * RH + (listenRows(g) * RH) / 2 });
        }
        for (const t of tgt) { t.tx = x0 + LW + GAP + RW / 2; t.m = worst(t.fs); nodes.push(t); links.push({ source: prog.id, target: t.id, fs: t.fs, listen: t.kind === "listen", m: t.m, from: shown(g.p.name) }); }
        y += hOf(g);
      }
    });
    nodes.forEach((n) => { n.x = n.tx; n.y = n.ty; });   // drawn in place: nothing moves on opening or expanding
    const progs = groups.length;
    count.textContent = `${plural(progs, "program")}, ${plural(nodes.length - progs, "address", "addresses")}`;
    empty.hidden = nodes.length > 0;
    size(); G.graphData({ nodes, links }); fit();
  }
  const pill = (g, n, s, k) => {
    const H = n.h ?? PH, x = n.x - n.w / 2, y = n.y - H / 2, col = colour(n.m);
    g.globalAlpha = k;
    g.beginPath(); if (g.roundRect) g.roundRect(x, y, n.w, H, PH / 2); else g.rect(x, y, n.w, H);
    g.fillStyle = C.fill; g.fill();
    g.lineWidth = (col ? 1.6 : 1) / Math.min(Math.max(s, 0.8), 2); g.strokeStyle = col ?? C.line; g.setLineDash(n.kind === "listen" ? [4, 3] : []); g.stroke(); g.setLineDash([]);
    g.textBaseline = "middle"; g.textAlign = "left"; g.font = `${n.kind === "listen" ? "italic " : ""}11.5px ${FONT_STACK}`; g.fillStyle = col ?? (n.kind === "listen" ? C.l2 : C.l1);
    // the label is trimmed to the pill, leaving room for the place note and the count
    let subW = 0;
    if (n.sub) { g.save(); g.font = `10.5px ${FONT_STACK}`; subW = g.measureText(`  ${n.sub}`).width; g.restore(); }
    const room = n.w - 22 - subW - (n.kind === "prog" ? 24 : 0);
    let lab = n.label;
    while (lab.length > 2 && g.measureText(lab).width > room) lab = `${lab.slice(0, -2)}…`;
    if (n.lines) { n.lines.forEach((ln, i) => g.fillText(ln, x + 11, n.y - ((n.lines.length - 1) * 14) / 2 + i * 14 + 0.5)); g.globalAlpha = 1; return; }
    g.fillText(lab, x + 11, n.y + 0.5);
    if (n.sub) { const w = g.measureText(lab).width; g.font = `10.5px ${FONT_STACK}`; g.fillStyle = C.l3; g.fillText(`  ${n.sub}`, x + 11 + w, n.y + 0.5); }
    if (n.kind === "prog") { g.textAlign = "right"; g.font = `10.5px ${FONT_STACK}`; g.fillStyle = C.l3; g.fillText(String(n.fs.length), x + n.w - 11, n.y + 0.5); }
    g.globalAlpha = 1;
  };
  const curve = (l) => { const a = l.source, b = l.target, sx = a.x + a.w / 2, ex = b.x - b.w / 2, dx = (ex - sx) * 0.5; return [sx, a.y, sx + dx, a.y, ex - dx, b.y, ex, b.y]; };
  const hotLink = (l) => hov != null && (hov === l || l.source.id === hov.id || l.target.id === hov.id);
  const rowsFor = (o) => tipRows(o.fs);
  const related = (n) => hov == null || hov === n || (hov.kind ? links.some((l) => (l.source === hov || l.target === hov) && (l.source === n || l.target === n)) : hov.source === n || hov.target === n);
  const titleFor = (o) => (o.kind ? o.full : `${o.from} → ${o.listen ? "listening" : o.target.full}`);

  function ensure() {
    if (G || dead) return;
    G = new ForceGraph(host).backgroundColor("rgba(0,0,0,0)").nodeRelSize(1).d3VelocityDecay(0.35).nodeLabel(() => "").linkLabel(() => "").enableZoomInteraction(false).enableNodeDrag(false)
      .onRenderFramePre(() => { C = { fill: rgbVar("--fill-2"), line: rgbVar("--hairline-strong"), tint: rgbVar("--tint"), l1: rgbVar("--label-1"), l2: rgbVar("--label-2"), l3: rgbVar("--label-3") }; if (!host.isConnected) G.pauseAnimation(); })
      .linkCanvasObjectMode(() => "replace")
      .linkCanvasObject((l, g, s) => {
        const hot = hotLink(l), dim = hov != null && !hot, c = curve(l), z = Math.min(Math.max(s, 0.8), 2), col = colour(l.m);
        g.beginPath(); g.moveTo(c[0], c[1]); g.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]);
        g.strokeStyle = col ?? C.tint; g.globalAlpha = dim ? 0.12 : hot ? 1 : col ? 0.85 : 0.7; g.lineCap = "round";
        g.lineWidth = ((hot ? 1.5 : 1) * Math.min(4.5, 1.1 + Math.log2(l.fs.length))) / z;
        // dashes march from the program to the remote end; listening edges stay still
        if (l.listen) g.setLineDash([4 / z, 3 / z]); else { g.setLineDash([7 / z, 6 / z]); g.lineDashOffset = flowOffset(26) / z; }
        g.stroke(); g.setLineDash([]);
        // chevrons travel program to remote end along connected edges
        if (!l.listen && !dim) { g.globalAlpha = 1; g.lineWidth = 1.6 / z; flowChevrons(g, l, c, s, { n: hot ? 3 : 2, seed: (l.index ?? 0) * 0.37 }); }
        g.beginPath(); g.moveTo(c[6] + 1, c[7]); g.lineTo(c[6] - 7, c[7] - 3.6); g.lineTo(c[6] - 7, c[7] + 3.6); g.closePath(); g.fillStyle = g.strokeStyle; g.fill();
        g.globalAlpha = 1;
      })
      .linkPointerAreaPaint((l, color, g) => { const c = curve(l); g.beginPath(); g.moveTo(c[0], c[1]); g.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]); g.strokeStyle = color; g.lineWidth = 9; g.stroke(); })
      .nodeCanvasObject((n, g, s) => pill(g, n, s, related(n) ? 1 : 0.45))
      .nodePointerAreaPaint((n, color, g) => { g.fillStyle = color; g.fillRect(n.x - n.w / 2, n.y - (n.h ?? PH) / 2, n.w, n.h ?? PH); })
      .onNodeHover((n) => { hov = n; host.style.cursor = n ? "pointer" : ""; if (n) tipShow(last, titleFor(n), rowsFor(n), colour(n.m)); else tipHide(); animate(); })
      .onLinkHover((l) => { if (hov && hov.kind) return; hov = l; host.style.cursor = l ? "pointer" : ""; if (l) tipShow(last, titleFor(l), rowsFor(l), colour(l.m)); else tipHide(); animate(); })
      .onNodeClick((n) => { tipHide(); open(n.fs[0]); })
      .onLinkClick((l) => { tipHide(); open(l.fs[0]); });
    G.d3Force("center", null); G.d3Force("charge").strength(0); G.d3Force("link").strength(0);
    let ns = [];
    const pull = (a) => { const k = Math.max(a, 0.1); ns.forEach((n) => { if (n.fx != null) return; n.vx += (n.tx - n.x) * 0.4 * k; n.vy += (n.ty - n.y) * 0.4 * k; }); };
    pull.initialize = (a) => { ns = a; };
    G.d3Force("pull", pull);
    cal = calm(G, { warmup: 0, settle: () => animate() });
    io = new IntersectionObserver(([e]) => { onScreen = e.isIntersecting; animate(); }); io.observe(host);
    host.addEventListener("pointermove", (e) => { last = e; if (hov) tipShow(e, titleFor(hov), rowsFor(hov), colour(hov.m)); }, sig);
    host.addEventListener("pointerleave", () => { tipHide(); if (hov) { hov = null; animate(); } }, sig);
    addEventListener("scroll", () => { if (hov) { hov = null; animate(); } tipHide(); }, { capture: true, passive: true, signal: ac.signal });
    host.addEventListener("wheel", (e) => { if (!(e.ctrlKey || e.metaKey)) return pan(e); e.preventDefault(); G.zoom(Math.max(0.15, Math.min(6, G.zoom() * Math.exp(-e.deltaY * 0.01))), 0); }, { passive: false, signal: ac.signal });
    let t;
    ro = new ResizeObserver(() => { if (!host.clientWidth) return; size(); clearTimeout(t); t = setTimeout(() => { if (Math.abs(host.clientWidth - lastW) > 8) build(); }, 200); }); ro.observe(host);
    size();
    build();
  }
  requestAnimationFrame(ensure);
  card.node._dispose = () => { dead = true; ac.abort(); io?.disconnect(); ro?.disconnect(); tipHide(); G?._destructor?.(); };   // network.js calls this on leaving the page
  return card.node;
}
