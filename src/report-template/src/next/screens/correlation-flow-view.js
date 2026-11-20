// Flow strip for one finding: module -> record -> the chain of items the records connect. Ported from main's renderFlow, drawn with theme tokens.
import { S, SEV, tipShow, tipHide } from "./evkit.js";
import { ICON_PATHS, itemRows, stepRows, timeOrder, NO_TIME } from "../../modules/correlation-flow.js";
import { leaf, clip, ellipsize, shortWhen } from "../../modules/correlation-ui.js";
import { reduced } from "./graph-calm.js";

let seq = 0;
const ROW = 20, mctx = document.createElement("canvas").getContext("2d");
/** Ellipsise text to a pixel width at the given SVG font size, measured, so neighbouring labels cannot collide. */
let FAM = ""; // body font, read once per draw
const fit = (t, px, size) => { mctx.font = `${size}px ${FAM}`; return ellipsize(mctx, t, px); };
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

/** Natural size of the strip (what draw() makes at zoom 1). */
export const flowSize = (f) => ({ w: 400 + Math.max(1, f.chain.length - 1) * 120 + 110, h: (f.steps.length - 1) * 56 + 60 + 44 + 16 + 30 + 10 });

/** ctx: findings, moduleName(id), stepOn(s), isQuiet(s), openStep(f, s). Returns the svg (width/height/data-w/data-h set). */
export function drawFlow(f, ctx, minH = 360) {
  FAM = getComputedStyle(document.body).fontFamily;
  const steps = timeOrder(f.steps), n = steps.length, k = f.chain.length, { w: W, h: H } = flowSize(f), sp = 56;
  const svg = S("svg", { class: "gv-flowsvg", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Flow strip: ${f.title}` });
  svg.dataset.w = W; svg.dataset.h = H;
  const col = SEV[f.tier], r = 18, recX = 150, recW = 190, x0 = recX + recW + 60, x1 = W - 110, Y = 60 + ((n - 1) * sp) / 2, bandY = 60 + (n - 1) * sp + 44;
  [["Module", 16], ["Step", recX], ["Linked Items", x0 - 20]].forEach(([t, x]) => svg.appendChild(S("text", { x, y: 28, fill: "var(--label-3)", "font-size": 10.5, "letter-spacing": 1 }, t)));
  const recY = steps.map((_, i) => Y - ((n - 1) * sp) / 2 + i * sp);
  for (let i = 0; i < n;) {
    let j = i;
    while (j + 1 < n && steps[j + 1].module === steps[i].module) j++;
    svg.append(S("rect", { x: 16, y: recY[i] - 16, width: 116, height: recY[j] - recY[i] + 32, rx: 8, fill: "var(--fill-2)", stroke: "var(--hairline)" }),
      S("text", { x: 26, y: (recY[i] + recY[j]) / 2 + 4, fill: "var(--label-1)", "font-size": 12 }, clip(ctx.moduleName(steps[i].module), 15)));
    i = j + 1;
  }
  const X = f.chain.map((_, i) => (k === 1 ? (x0 + x1) / 2 : x0 + (i * (x1 - x0)) / (k - 1)));
  steps.forEach((s, i) => {
    const y = recY[i], dash = s.dashed ? "4 3" : null, on = ctx.stepOn(s), g = S("g", { opacity: on ? 1 : 0.25, "data-k": i });
    g.append(S("path", { d: `M132 ${y}L${recX} ${y}`, stroke: "var(--tint)", "stroke-opacity": 0.55, "stroke-width": 1.5 }),
      S("rect", { x: recX, y: y - 15, width: recW, height: 30, rx: 8, fill: "var(--fill-1, var(--fill-2))", stroke: "var(--hairline-strong)", "stroke-dasharray": dash }));
    const t = S("text", { x: recX + 10, y: y - 1, fill: "var(--label-1)", "font-size": 12 });
    t.append(S("tspan", { fill: "var(--tint)" }, `${i + 1}  `), S("tspan", {}, fit(s.step, recW - 44, 12)));
    t.appendChild(S("title", {}, s.step));
    g.appendChild(t);
    g.appendChild(S("text", { x: recX + 10, y: y + 11, fill: "var(--label-3)", "font-size": 9.5 }, s.ms == null ? NO_TIME : shortWhen(s.ms)));
    if (ctx.isQuiet(s)) g.appendChild(S("circle", { cx: recX + recW - 10, cy: y, r: 4, fill: "none", stroke: SEV.medium, "stroke-width": 1.4, "stroke-dasharray": "2 2" }));
    const x = X[s.node], level = Math.abs(y - Y) < 6, ey = level ? Y : y < Y ? Y - r - 2 : Y + r + 2, ex = level ? x - r - 2 : x;
    const d = `M${recX + recW} ${y}C${(recX + recW + ex) / 2} ${y},${ex} ${y},${ex} ${ey}`;
    g.appendChild(S("path", { d, fill: "none", stroke: "var(--tint)", "stroke-opacity": 0.5, "stroke-width": 1.3, "stroke-dasharray": dash }));
    if (on) chevron(g, d, 40);
    svg.appendChild(g);
    if (!on) svg.appendChild(S("text", { x: recX, y: y + 26, fill: "var(--label-3)", "font-size": 10 }, "Outside the filter"));
    const hit = S("rect", { x: recX, y: y - 15, width: recW, height: 30, fill: "transparent", tabindex: "0", role: "button", "data-hit": "", "aria-label": `Step ${i + 1}: ${s.step}. Open artefact` });
    hit.addEventListener("pointermove", (e) => { tipShow(e, `${i + 1}. ${s.step}`, stepRows(f, s, ctx.isQuiet(s))); focus(i); });
    hit.addEventListener("pointerleave", () => { tipHide(); focus(null); });
    hit.addEventListener("click", () => ctx.openStep(f, s));
    hit.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ctx.openStep(f, s); } });
    svg.appendChild(hit);
  });
  const sg = S("g");
  for (let i = 0; i < k - 1; i++) {
    const d = `M${X[i] + r + 5} ${Y}L${X[i + 1] - r - 5} ${Y}`;
    const vt = S("text", { x: (X[i] + X[i + 1]) / 2, y: Y - 8, fill: "var(--label-2)", "font-size": 10.5, "text-anchor": "middle" }, fit(f.chain[i + 1].verb, (x1 - x0) / Math.max(1, k - 1) - 14, 10.5));
    vt.appendChild(S("title", {}, f.chain[i + 1].verb));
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
    ng.prepend(S("path", { d: `M${x} ${Y + r + 6}V${bandY - 12 + (i % 2) * ROW}`, stroke: "var(--tint)", "stroke-opacity": 0.22, "stroke-width": 1, "stroke-dasharray": "2 3" }));
    const hit = S("circle", { cx: x, cy: Y, r: r + 4, fill: "transparent", "data-hit": "" });
    hit.addEventListener("pointermove", (e) => tipShow(e, leaf(f.chain[i].id), itemRows(ctx.findings, f.chain[i].id), col));
    hit.addEventListener("pointerleave", tipHide);
    ng.appendChild(hit);
    // same-row neighbours are two spacings apart; the label may use that minus a gutter, and the row below never reaches it vertically
    const full = leaf(f.chain[i].id), lt = S("text", { x, y: bandY + (i % 2) * ROW, fill: "var(--label-1)", "text-anchor": "middle", "font-size": 11 }, fit(full, Math.min(k === 1 ? 420 : 2 * ((x1 - x0) / (k - 1)) - 16, 2 * (W - x) - 8), 11));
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
