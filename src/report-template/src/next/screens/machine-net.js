// Network endpoints diagram: the old multi-column program -> remote map (balanced columns, Bezier lines weighted by socket count), restyled to the theme tokens.
import { mapNodes, hostOf, placeOf } from "../../modules/correlation-endpoints.js";
import { el, S, SEV, vizCard, svgZoom, tipShow, tipHide, TIER_RANK, plural } from "./evkit.js";
import { clip } from "../../modules/correlation-ui.js";

const portOf = (a) => String(a ?? "").split(":").pop();
const MAP_COL_W = 620, RH = 30, LW = 230, GAP = 36, RW = 310, PAD = 12, COL_GAP = 20, TOP = 30, GROUP_GAP = 14;

/** E: buildEndpoints result; flagOf(fact) -> {tier,text}|null; open(fact) opens a record. Returns the card element. */
export function networkMap(E, flagOf, open) {
  const worst = (fs) => fs.map(flagOf).filter(Boolean).sort((a, b) => TIER_RANK[b.tier] - TIER_RANK[a.tier])[0] ?? null;
  const tipRows = (fs) => [["Sockets", fs.length], ["States", [...new Set(fs.map((f) => f.Fields.state ?? "—"))].join(", ")], ["PIDs", [...new Set(fs.map((f) => f.Fields.pid ?? "—"))].join(", ")], ["Protocol", [...new Set(fs.map((f) => f.Fields.protocol ?? "—"))].join(", ")], ["Flag", worst(fs)?.text]];
  let z = null;
  const card = vizCard({ title: "Network map", sub: `${plural(E.conns.length, "socket")}. Solid: connected. Dashed: listening. Colour: flagged.`, bodyCls: "panable", onZoom: (f) => z?.zoom(f), onReset: () => z?.reset(), onExpand: () => draw() });

  function build(cols, cw) {
    const { left } = mapNodes(E.conns);
    const rowsOf = (p) => p.remotes.size + (p.listen.length ? 1 : 0), groupH = (p) => rowsOf(p) * RH + GROUP_GAP;
    const colW = Math.max(PAD + LW + GAP + RW + PAD, Math.floor((cw - (cols - 1) * COL_GAP) / cols)), RWD = colW - PAD * 2 - LW - GAP;
    // fill columns in reading order, moving on once a column holds its share
    const share = left.reduce((n, p) => n + groupH(p), 0) / cols, columns = [[]];
    let used = 0;
    for (const p of left) { if (used >= share && columns.length < cols) { columns.push([]); used = 0; } columns.at(-1).push(p); used += groupH(p); }
    const colH = columns.map((c) => c.reduce((n, p) => n + groupH(p), 0));
    const W = columns.length * colW + (columns.length - 1) * COL_GAP, H = TOP + Math.max(...colH) + 4;
    const svg = S("svg", { width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Programs and the addresses they connect to" });
    svg.dataset.w = W; svg.dataset.h = H;
    const hover = (n, fn) => { n.addEventListener("pointermove", fn); n.addEventListener("pointerleave", tipHide); };
    const pill = (x, y, w, label, sub, col, dashed, fs, title) => {
      const g = S("g", { "data-hit": "", tabindex: "0", role: "button", "aria-label": `${title}. Open record`, style: "cursor:pointer" });
      g.append(S("rect", { x, y: y - 12, width: w, height: 24, rx: 12, fill: "var(--fill-2)", stroke: col ?? "var(--hairline-strong)", "stroke-width": col ? 1.6 : 1, "stroke-dasharray": dashed ? "4 3" : null }));
      const t = S("text", { x: x + 12, y: y + 4, fill: col ?? "var(--label-1)", "font-size": 12, "font-family": "var(--font-mono)" }, label);
      if (sub) t.appendChild(S("tspan", { fill: "var(--label-3)", "font-family": "inherit", "font-size": 11 }, `  ${sub}`));
      g.appendChild(t);
      hover(g, (e) => tipShow(e, title, tipRows(fs), col));
      g.addEventListener("click", () => open(fs[0]));
      g.addEventListener("keydown", (e) => { if (e.key === "Enter") open(fs[0]); });
      return g;
    };
    const drawn = [];
    columns.forEach((group, ci) => {
      const x0 = ci * (colW + COL_GAP), lx = x0 + PAD, rx = lx + LW + GAP;
      svg.append(S("text", { x: lx, y: 16, fill: "var(--label-3)", "font-size": 11, "letter-spacing": 1 }, "PROGRAM"), S("text", { x: rx, y: 16, fill: "var(--label-3)", "font-size": 11, "letter-spacing": 1 }, "TALKS TO, OR LISTENS ON"));
      let y = TOP;
      for (const p of group) {
        const n = rowsOf(p), py = y + (n * RH) / 2;
        const targets = [...p.remotes].map(([addr, fs], i) => ({ y: y + (i + 0.5) * RH, fs, addr }));
        if (p.listen.length) targets.push({ y: y + (p.remotes.size + 0.5) * RH, fs: p.listen, listen: true });
        for (const t of targets) {
          const m = worst(t.fs), x1 = lx + LW, x2 = rx, d = `M${x1} ${py}C${(x1 + x2) / 2} ${py},${(x1 + x2) / 2} ${t.y},${x2} ${t.y}`;
          svg.appendChild(S("path", { d, fill: "none", stroke: m ? SEV[m.tier] : "var(--tint)", "stroke-opacity": m ? 0.9 : 0.45, "stroke-width": Math.min(5, 1.2 + Math.log2(t.fs.length)), "stroke-dasharray": t.listen ? "4 3" : null }));
          const hit = S("path", { d, fill: "none", stroke: "transparent", "stroke-width": 10, "data-hit": "", style: "cursor:pointer" });
          hover(hit, (e) => tipShow(e, `${p.name} → ${t.listen ? "listening" : t.addr}`, tipRows(t.fs), m ? SEV[m.tier] : null));
          hit.addEventListener("click", () => open(t.fs[0]));
          svg.appendChild(hit);
        }
        drawn.push({ p, py, lx, rx, targets });
        y += groupH(p);
      }
    });
    // pills over the lines
    for (const { p, py, lx, rx, targets } of drawn) {
      const t = worst(p.facts);
      svg.appendChild(pill(lx, py, LW, clip(p.name, 26), `${p.facts.length}`, t ? SEV[t.tier] : null, false, p.facts, p.name));
      for (const n of targets) {
        if (n.listen) {
          const ports = [...new Set(n.fs.map((f) => portOf(f.Fields.local_address)))];
          svg.appendChild(pill(rx, n.y, RWD, clip(`listening ${ports.slice(0, 5).map((x) => `:${x}`).join(" ")}${ports.length > 5 ? ` +${ports.length - 5}` : ""}`, 40), null, null, true, n.fs, `${p.name} listening on ${ports.map((x) => `:${x}`).join(" ")}`));
        } else {
          const fl = worst(n.fs);
          svg.appendChild(pill(rx, n.y, RWD, clip(n.addr, 30), placeOf(hostOf(n.addr)), fl ? SEV[fl.tier] : null, false, n.fs, n.addr));
        }
      }
    }
    return svg;
  }
  function draw() {
    if (!card.node.isConnected) return;
    const ex = card.isOpen(), cw = card.body.clientWidth || 1000;
    card.body.replaceChildren();
    const svg = build(Math.max(1, Math.floor((cw + 20) / MAP_COL_W)), cw - 4);
    card.body.appendChild(svg);
    z = svgZoom(card.body, svg, { min: 0.3, max: 3 });
    // fit the card width (never enlarged), full height: no inner scrolling
    if (ex) z.refit(1.6); else z.set(Math.min(1, (card.body.clientWidth - 4) / +svg.dataset.w));
  }
  requestAnimationFrame(draw);
  let t; addEventListener("resize", () => { clearTimeout(t); t = setTimeout(draw, 150); });
  card.node.classList.add("net-map");
  return card.node;
}
