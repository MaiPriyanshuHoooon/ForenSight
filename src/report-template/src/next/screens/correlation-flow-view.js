// Flow strip for one finding: module -> step -> the chain of items the steps connect. Drawn at 100%, never scaled down; it pans by drag or scroll.
import { S, SEV, tipShow, tipHide, el, seg } from "./evkit.js";
import { ICON_PATHS, itemRows, stepRows, timeOrder, NO_TIME } from "../../modules/correlation-flow.js";
import { leaf, ellipsize, shortWhen } from "../../modules/correlation-ui.js";
import { reduced } from "./graph-calm.js";
import "./graphs.css";

let seq = 0;
const mctx = document.createElement("canvas").getContext("2d");
let FAM = ""; // body font, read once per draw
/** Lines of text wrapped to a pixel width (long words break at the width); only text beyond max lines ends in an ellipsis. */
function wrap(text, px, size, max) {
  mctx.font = `${size}px ${FAM}`;
  const w = (x) => mctx.measureText(x).width, lines = [];
  let cur = "";
  for (let word of String(text).slice(0, 400).split(/\s+/).filter(Boolean)) {
    while (w(word) > px && word.length > 1) {
      let lo = 1; while (lo < word.length - 1 && w(word.slice(0, lo + 1)) <= px) lo++;
      if (cur) { lines.push(cur); cur = ""; }
      lines.push(word.slice(0, lo)); word = word.slice(lo);
    }
    const next = cur ? `${cur} ${word}` : word;
    if (w(next) <= px) cur = next; else { lines.push(cur); cur = word; }
  }
  if (cur) lines.push(cur);
  if (lines.length > max) { const keep = lines.slice(0, max); keep[max - 1] = ellipsize(mctx, lines.slice(max - 1).join(" "), px); return keep; }
  return lines;
}
/** One small chevron per path, travelling slowly and steadily; none under reduced motion. */
function chevron(svg, d, speed) {
  if (reduced()) return;
  const id = `gv-mp${seq++}`, p = S("path", { id, d, fill: "none", stroke: "none" }), len = p.getTotalLength?.() || 100, dur = Math.max(2.4, len / speed);
  const c = S("path", { d: "M-2.5 -3.5L1.5 0L-2.5 3.5", fill: "none", stroke: "var(--tint)", "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round", class: "gv-chev", opacity: 0.7 });
  const a = S("animateMotion", { dur: `${dur}s`, repeatCount: "indefinite", rotate: "auto" });
  const mp = document.createElementNS("http://www.w3.org/2000/svg", "mpath");
  mp.setAttribute("href", `#${id}`); a.appendChild(mp); c.appendChild(a);
  svg.append(p, c);
}
const icon = (g, kind, cx, cy, col, size = 17) => g.appendChild(S("path", { d: ICON_PATHS[kind] ?? ICON_PATHS.file, transform: `translate(${cx - size / 2} ${cy - size / 2}) scale(${size / 24})`, fill: "none", stroke: col, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round", "pointer-events": "none" }));

const SP = 190, SPAN = 56, MOD = { x: 16, w: 140 }, REC = { x: 176, w: 270 }, X0 = REC.x + REC.w + 90, LBL_LINES = 4;
/** Natural size of the strip: it is drawn at this size and never shrunk. */
export const flowSize = (f) => ({ w: X0 + Math.max(0, f.chain.length - 1) * SP + 150, h: (f.steps.length - 1) * SPAN + 60 + 44 + 14 * LBL_LINES + 30 });

/** ctx: findings, moduleName(id), stepOn(s), isQuiet(s), stepTitle(f, s), openStep(f, s). Returns the svg (width/height/data-w/data-h set). */
export function drawFlow(f, ctx) {
  FAM = getComputedStyle(document.body).fontFamily;
  const steps = timeOrder(f.steps), n = steps.length, k = f.chain.length, { w: W, h: H } = flowSize(f);
  const svg = S("svg", { class: "gv-flowsvg", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Flow strip: ${ctx.title ?? f.title}` });
  svg.dataset.w = W; svg.dataset.h = H;
  const col = SEV[f.tier], r = 18, Y = 60 + ((n - 1) * SPAN) / 2, bandY = 60 + (n - 1) * SPAN + 48;
  [["Module", MOD.x], ["Step", REC.x], ["Linked Items", X0 - 40]].forEach(([t, x]) => svg.appendChild(S("text", { x, y: 28, fill: "var(--label-3)", "font-size": 10.5, "letter-spacing": 1 }, t)));
  const recY = steps.map((_, i) => 60 + i * SPAN);
  for (let i = 0; i < n;) {
    let j = i;
    while (j + 1 < n && steps[j + 1].module === steps[i].module) j++;
    const lines = wrap(ctx.moduleName(steps[i].module), MOD.w - 20, 12, 2), my = (recY[i] + recY[j]) / 2 - ((lines.length - 1) * 7);
    svg.appendChild(S("rect", { x: MOD.x, y: recY[i] - 22, width: MOD.w, height: recY[j] - recY[i] + 44, rx: 8, fill: "var(--fill-2)", stroke: "var(--hairline)" }));
    const mt = S("text", { x: MOD.x + 10, y: my + 4, fill: "var(--label-1)", "font-size": 12 });
    lines.forEach((l, li) => mt.appendChild(S("tspan", { x: MOD.x + 10, dy: li ? 14 : 0 }, l)));
    svg.appendChild(mt);
    i = j + 1;
  }
  const X = f.chain.map((_, i) => X0 + i * SP);
  steps.forEach((s, i) => {
    const y = recY[i], dash = s.dashed ? "4 3" : null, on = ctx.stepOn(s), g = S("g", { opacity: on ? 1 : 0.25, "data-k": i });
    g.append(S("path", { d: `M${MOD.x + MOD.w} ${y}L${REC.x} ${y}`, stroke: "var(--tint)", "stroke-opacity": 0.55, "stroke-width": 1.5 }),
      S("rect", { x: REC.x, y: y - 22, width: REC.w, height: 44, rx: 8, fill: "var(--fill-1, var(--fill-2))", stroke: "var(--hairline-strong)", "stroke-dasharray": dash }));
    const lines = wrap(ctx.stepTitle(f, s), REC.w - 40, 12, 2), t = S("text", { x: REC.x + 10, y: y - (lines.length > 1 ? 9 : 3), fill: "var(--label-1)", "font-size": 12 });
    t.appendChild(S("tspan", { fill: "var(--tint)" }, `${i + 1}  `));
    lines.forEach((l, li) => t.appendChild(S("tspan", li ? { x: REC.x + 10, dy: 13 } : {}, l)));
    g.appendChild(t);
    g.appendChild(S("text", { x: REC.x + 10, y: y + 17, fill: "var(--label-3)", "font-size": 9.5 }, s.ms == null ? NO_TIME : shortWhen(s.ms)));
    if (ctx.isQuiet(s)) g.appendChild(S("circle", { cx: REC.x + REC.w - 12, cy: y, r: 4, fill: "none", stroke: SEV.medium, "stroke-width": 1.4, "stroke-dasharray": "2 2" }));
    const x = X[s.node], level = Math.abs(y - Y) < 6, ey = level ? Y : y < Y ? Y - r - 2 : Y + r + 2, ex = level ? x - r - 2 : x;
    const d = `M${REC.x + REC.w} ${y}C${(REC.x + REC.w + ex) / 2} ${y},${ex} ${y},${ex} ${ey}`;
    g.appendChild(S("path", { d, fill: "none", stroke: "var(--tint)", "stroke-opacity": 0.5, "stroke-width": 1.3, "stroke-dasharray": dash }));
    if (on) chevron(g, d, 40);
    svg.appendChild(g);
    if (!on) svg.appendChild(S("text", { x: REC.x, y: y + 34, fill: "var(--label-3)", "font-size": 10 }, "Outside the filter"));
    const hit = S("rect", { x: REC.x, y: y - 22, width: REC.w, height: 44, fill: "transparent", tabindex: "0", role: "button", "data-hit": "", "aria-label": `Step ${i + 1}: ${ctx.stepTitle(f, s)}. Open artefact` });
    hit.addEventListener("pointermove", (e) => { wide(true); tipShow(e, `${i + 1}. ${ctx.stepTitle(f, s)}`, stepRows(f, s, ctx.isQuiet(s), ctx.moduleName)); focus(i); });
    hit.addEventListener("pointerleave", () => { tipHide(); focus(null); });
    hit.addEventListener("click", () => ctx.openStep(f, s));
    hit.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ctx.openStep(f, s); } });
    svg.appendChild(hit);
  });
  // connectors only where a step recorded a link to the one before it; a posture finding links nothing
  const sg = S("g");
  for (let i = 0; i < k - 1; i++) {
    const verb = f.chain[i + 1].verb;
    if (!verb) continue;
    const d = `M${X[i] + r + 5} ${Y}L${X[i + 1] - r - 5} ${Y}`;
    const lines = wrap(verb, SP - 44, 10.5, 3), vt = S("text", { x: (X[i] + X[i + 1]) / 2, y: Y - 10 - (lines.length - 1) * 12, fill: "var(--label-2)", "font-size": 10.5, "text-anchor": "middle" });
    lines.forEach((l, li) => vt.appendChild(S("tspan", { x: (X[i] + X[i + 1]) / 2, dy: li ? 12 : 0 }, l)));
    vt.appendChild(S("title", {}, verb));
    sg.append(S("path", { d, stroke: "var(--tint)", "stroke-width": 9, "stroke-opacity": 0.14, "stroke-linecap": "round" }),
      S("path", { d, stroke: "var(--tint)", "stroke-width": 2, "stroke-dasharray": steps.find((s) => s.node === i + 1)?.dashed ? "5 4" : null }),
      vt);
    chevron(sg, d, 30);
  }
  svg.appendChild(sg);
  X.forEach((x, i) => {
    const ng = S("g", { "data-n": i });
    ng.append(S("circle", { cx: x, cy: Y, r: r + 6, fill: col, opacity: 0.08 }), S("circle", { cx: x, cy: Y, r, fill: "var(--canvas)", stroke: col, "stroke-width": 2.4 }));
    icon(ng, f.chain[i].kind, x, Y, col);
    ng.prepend(S("path", { d: `M${x} ${Y + r + 6}V${bandY - 14}`, stroke: "var(--tint)", "stroke-opacity": 0.22, "stroke-width": 1, "stroke-dasharray": "2 3" }));
    const hit = S("circle", { cx: x, cy: Y, r: r + 4, fill: "transparent", "data-hit": "" });
    const full = f.chain[i].id;
    hit.addEventListener("pointermove", (e) => { wide(false); tipShow(e, leaf(full), itemRows(ctx.findings, full, ctx.moduleName), col); });
    hit.addEventListener("pointerleave", tipHide);
    ng.appendChild(hit);
    // the label wraps in its own column; the whole value is in the hover
    const lines = wrap(leaf(full), SP - 16, 11, LBL_LINES), lt = S("text", { x, y: bandY, fill: "var(--label-1)", "text-anchor": "middle", "font-size": 11 });
    lines.forEach((l, li) => lt.appendChild(S("tspan", { x, dy: li ? 13 : 0 }, l)));
    lt.appendChild(S("title", {}, full)); ng.appendChild(lt);
    svg.appendChild(ng);
  });
  // hovering a step lights that step and the item it points at; the rest dims
  function focus(k2) {
    svg.classList.toggle("gv-focus", k2 != null);
    svg.querySelectorAll("[data-k]").forEach((e) => e.classList.toggle("gv-hot", k2 != null && +e.dataset.k === k2));
    svg.querySelectorAll("[data-n]").forEach((e) => e.classList.toggle("gv-hot", k2 != null && +e.dataset.n === steps[k2]?.node));
  }
  return svg;
}
/** The step hover card is wide, so each row reads on one line. */
const wide = (on) => document.querySelector(".ev-tip")?.classList.toggle("wide", on);

/** One finding as a graph: its items on a ring in step order (an account in the middle), linked in that order. Drawn at 100%; pans like the strip. */
export function drawGraph(f, ctx) {
  FAM = getComputedStyle(document.body).fontFamily;
  const k = f.chain.length, R = Math.max(210, k * 40), RY = R * 0.72, LW = 150, W = 2 * R + LW + 80, H = 2 * RY + 150, cx = W / 2, cy = H / 2, col = SEV[f.tier], r = 17;
  const svg = S("svg", { class: "gv-flowsvg", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Graph: ${ctx.title ?? f.title}` });
  svg.dataset.w = W; svg.dataset.h = H;
  const pos = f.chain.map((_, i) => { const a = -Math.PI / 2 + (i * 2 * Math.PI) / Math.max(1, k); return k === 1 ? [cx, cy] : [cx + R * Math.cos(a), cy + RY * Math.sin(a)]; });
  const accts = [...new Set(f.steps.map((s) => s.account).filter(Boolean))].slice(0, 3), apos = accts.map((_, i) => [cx, cy + (i - (accts.length - 1) / 2) * 56]);
  if (k >= 3) accts.forEach((a, ai) => f.steps.forEach((s) => { if (s.account === a) svg.appendChild(S("path", { d: `M${apos[ai][0]} ${apos[ai][1]}L${pos[s.node][0]} ${pos[s.node][1]}`, stroke: "var(--tint)", "stroke-opacity": 0.16, "stroke-width": 1, "stroke-dasharray": "3 4" })); }));
  const labels = S("g");
  for (let i = 0; i < k - 1; i++) {
    const verb = f.chain[i + 1].verb, [x1, y1] = pos[i], [x2, y2] = pos[i + 1], len = Math.hypot(x2 - x1, y2 - y1) || 1, ux = (x2 - x1) / len, uy = (y2 - y1) / len, sx = x1 + ux * (r + 3), sy = y1 + uy * (r + 3), ex = x2 - ux * (r + 5), ey = y2 - uy * (r + 5);
    svg.append(S("path", { d: `M${sx} ${sy}L${ex} ${ey}`, stroke: "var(--tint)", "stroke-width": 2, "stroke-opacity": 0.7, "stroke-dasharray": f.steps.find((s) => s.node === i + 1)?.dashed ? "5 4" : null }),
      S("path", { d: `M${ex - ux * 7 - uy * 4} ${ey - uy * 7 + ux * 4}L${ex} ${ey}L${ex - ux * 7 + uy * 4} ${ey - uy * 7 - ux * 4}`, fill: "none", stroke: "var(--tint)", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round" }));
    if (!verb) continue;
    const lines = wrap(verb, 130, 10.5, 2), mx = (x1 + x2) / 2, my = (y1 + y2) / 2 - ((lines.length - 1) * 6), t = S("text", { x: mx, y: my, fill: "var(--label-2)", "font-size": 10.5, "text-anchor": "middle", stroke: "var(--canvas)", "stroke-width": 4, "paint-order": "stroke" });
    lines.forEach((l, li) => t.appendChild(S("tspan", { x: mx, dy: li ? 12 : 0 }, l)));
    t.appendChild(S("title", {}, verb)); labels.appendChild(t);
  }
  const node = (x, y, kind, label, full, rows, onClick) => {
    const g = S("g");
    g.append(S("circle", { cx: x, cy: y, r: r + 6, fill: col, opacity: 0.08 }), S("circle", { cx: x, cy: y, r, fill: "var(--canvas)", stroke: col, "stroke-width": 2.4 }));
    icon(g, kind, x, y, col);
    const lines = wrap(label, LW, 11, 3), lt = S("text", { x, y: y + r + 16, fill: "var(--label-1)", "text-anchor": "middle", "font-size": 11, stroke: "var(--canvas)", "stroke-width": 4, "paint-order": "stroke" });
    lines.forEach((l, li) => lt.appendChild(S("tspan", { x, dy: li ? 13 : 0 }, l)));
    lt.appendChild(S("title", {}, full)); g.appendChild(lt);
    const hit = S("circle", { cx: x, cy: y, r: r + 4, fill: "transparent", "data-hit": "", tabindex: "0", role: "button", "aria-label": `${label}. Open artefact` });
    hit.addEventListener("pointermove", (e) => { wide(false); tipShow(e, label, rows, col); });
    hit.addEventListener("pointerleave", tipHide);
    if (onClick) { hit.addEventListener("click", onClick); hit.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onClick(); } }); }
    g.appendChild(hit); svg.appendChild(g);
  };
  svg.appendChild(labels);
  f.chain.forEach((c, i) => node(pos[i][0], pos[i][1], c.kind, leaf(c.id), c.id, itemRows([f], c.id, ctx.moduleName), () => ctx.openStep(f, f.steps.find((s) => s.node === i))));
  if (k >= 3) accts.forEach((a, i) => node(apos[i][0], apos[i][1], "account", a, a, [["Type", "Account"]]));
  return svg;
}

/** The strip or the graph of one finding in a pannable box (drag with the hand cursor, or scroll). Returns { node, draw() }. */
export function flowCard(f, ctx) {
  const wrapEl = el("div", { class: "gv-flowwrap fstrip", tabindex: "0", "aria-label": "Drag to pan." });
  let pan = null, mode = "strip";
  wrapEl.addEventListener("pointerdown", (e) => { if (e.button !== 0 || e.target.closest?.("[data-hit]")) return; pan = { x: e.clientX, y: e.clientY, l: wrapEl.scrollLeft, t: wrapEl.scrollTop }; wrapEl.setPointerCapture?.(e.pointerId); wrapEl.classList.add("ev-panning"); });
  wrapEl.addEventListener("pointermove", (e) => { if (pan) { wrapEl.scrollLeft = pan.l - (e.clientX - pan.x); wrapEl.scrollTop = pan.t - (e.clientY - pan.y); } });
  const end = () => { pan = null; wrapEl.classList.remove("ev-panning"); };
  wrapEl.addEventListener("pointerup", end); wrapEl.addEventListener("pointercancel", end);
  const draw = () => { tipHide(); wrapEl.replaceChildren((mode === "graph" ? drawGraph : drawFlow)(f, ctx)); wrapEl.scrollTo(0, 0); };
  const sw = seg([{ key: "strip", label: "Flow Strip" }, { key: "graph", label: "Graph" }], mode, (k) => { mode = k; draw(); }, "View");
  const node = el("div", { class: "fstrip-box no-print" }, [el("div", { class: "fstrip-head" }, [el("h4", { class: "sheet-h" }, "How the Steps Connect"), sw.node]), wrapEl]);
  return { node, draw };
}
