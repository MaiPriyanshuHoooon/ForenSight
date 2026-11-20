// Flow strip for one finding: one box per distinct act in step order, with its count and date range. Drawn at 100%, never scaled down; it pans by drag or scroll.
import { S, SEV, tipShow, tipHide, el, seg } from "./evkit.js";
import { stepRows, NO_TIME } from "../../modules/correlation-flow.js";
import { ellipsize, shortWhen } from "../../modules/correlation-ui.js";
import { groupActs, rangeText, listMechs } from "../../modules/correlation-acts.js";
import { stepName } from "../../modules/correlation-display.js";
import { forceGraph } from "./correlation-net.js";
import "./graphs.css";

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
    if (w(next) <= px) cur = next; else { if (cur) lines.push(cur); cur = word; }
  }
  if (cur) lines.push(cur);
  if (lines.length > max) { const keep = lines.slice(0, max); keep[max - 1] = ellipsize(mctx, lines.slice(max - 1).join(" "), px); return keep; }
  return lines;
}
const BW = 200, GAP = 56, X0 = 16, Y0 = 18;
/** Natural size of the strip: it is drawn at this size and never shrunk. */
export const flowSize = (acts, bh) => ({ w: X0 * 2 + acts.length * BW + Math.max(0, acts.length - 1) * GAP, h: Y0 + bh + 34 });

/** ctx: stepOn(s), stepTitle(f, s), openStep(f, s), focusAct(f, act), moduleName(id). One box per distinct act in step order, plain arrows between; returns the svg. */
export function drawFlow(f, ctx) {
  FAM = getComputedStyle(document.body).fontFamily;
  const acts = groupActs(f.steps, stepName, ctx.factOf && ((s) => ctx.factOf(f, s))), col = SEV[f.tier];
  // every label shows in full: wrap to as many lines as it needs and size all boxes to the longest
  const titles = acts.map((a, i) => (a.steps.length === 1 ? ctx.stepTitle(f, a.steps[0]) : `${a.name}${a.n > 1 ? ` ×${a.n}` : ""}`)), wrapped = titles.map((t) => wrap(t, BW - 38, 12, Infinity));
  const BH = Math.max(54, 24 + 14 * Math.max(...wrapped.map((l) => l.length), 1)), { w: W, h: H } = flowSize(acts, BH);
  const svg = S("svg", { class: "gv-flowsvg", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Flow strip: ${ctx.title ?? f.title}` });
  svg.dataset.w = W; svg.dataset.h = H;
  const cy = Y0 + BH / 2;
  acts.forEach((a, i) => {
    const x = X0 + i * (BW + GAP), on = a.steps.some(ctx.stepOn), g = S("g", { opacity: on ? 1 : 0.25 }), one = a.steps.length === 1;
    const title = titles[i], lines = wrapped[i];
    g.append(S("rect", { x, y: Y0, width: BW, height: BH, rx: 8, fill: "var(--fill-1, var(--fill-2))", stroke: "var(--hairline-strong)" }));
    const t = S("text", { x: x + 10, y: cy - ((lines.length - 1) * 7) + 4, fill: "var(--label-1)", "font-size": 12 });
    t.appendChild(S("tspan", { fill: "var(--label-3)" }, `${i + 1}  `));
    lines.forEach((l, li) => t.appendChild(S("tspan", li ? { x: x + 24, dy: 14 } : {}, li < lines.length - 1 ? `${l} ` : l)));
    g.appendChild(t);
    g.appendChild(S("text", { x: x + BW / 2, y: Y0 + BH + 18, fill: "var(--label-3)", "font-size": 10.5, "text-anchor": "middle" }, a.first == null ? NO_TIME : rangeText(a.first, a.last)));
    if (i < acts.length - 1) {
      const x1 = x + BW + 8, x2 = x + BW + GAP - 8;
      g.append(S("path", { d: `M${x1} ${cy}L${x2} ${cy}`, stroke: col, "stroke-opacity": 0.6, "stroke-width": 1.6 }), S("path", { d: `M${x2 - 6} ${cy - 4}L${x2} ${cy}L${x2 - 6} ${cy + 4}`, fill: "none", stroke: col, "stroke-opacity": 0.8, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" }));
    }
    svg.appendChild(g);
    const open = () => (one ? ctx.openStep(f, a.steps[0]) : ctx.focusAct(f, a));
    const hit = S("rect", { x, y: Y0, width: BW, height: BH, fill: "transparent", tabindex: "0", role: "button", "data-hit": "", "aria-label": `Act ${i + 1}: ${title}. ${one ? "Open artefact" : "Show every occurrence"}` });
    hit.addEventListener("pointermove", (e) => { wide(true); tipShow(e, `${i + 1}. ${title}`, one ? stepRows(f, a.steps[0], ctx.isQuiet?.(a.steps[0]), ctx.moduleName) : [["Occurrences", String(a.n)], ["Seen in", listMechs(a.mechs)], ["First", a.first == null ? NO_TIME : rangeText(a.first)], ["Last", a.last == null ? NO_TIME : rangeText(a.last)]]); });
    hit.addEventListener("pointerleave", tipHide);
    hit.addEventListener("click", open);
    hit.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
    svg.appendChild(hit);
  });
  return svg;
}
/** The step hover card is wide, so each row reads on one line. */
const wide = (on) => document.querySelector(".ev-tip")?.classList.toggle("wide", on);

/** The strip or the graph of one finding in a pannable box (drag with the hand cursor, or scroll). Returns { node, draw() }. */
export function flowCard(f, ctx) {
  const wrapEl = el("div", { class: "gv-flowwrap fstrip", tabindex: "0", "aria-label": "Drag to pan." });
  let pan = null, mode = "strip", fg = null;
  wrapEl.addEventListener("pointerdown", (e) => { if (e.button !== 0 || e.target.closest?.("[data-hit]")) return; pan = { x: e.clientX, y: e.clientY, l: wrapEl.scrollLeft, t: wrapEl.scrollTop }; wrapEl.setPointerCapture?.(e.pointerId); wrapEl.classList.add("ev-panning"); });
  wrapEl.addEventListener("pointermove", (e) => { if (pan) { wrapEl.scrollLeft = pan.l - (e.clientX - pan.x); wrapEl.scrollTop = pan.t - (e.clientY - pan.y); } });
  const end = () => { pan = null; wrapEl.classList.remove("ev-panning"); };
  wrapEl.addEventListener("pointerup", end); wrapEl.addEventListener("pointercancel", end);
  const reset = el("button", { type: "button", class: "btn ghost", hidden: "", title: "Return every node to its place", onClick: () => fg?.reset() }, "Reset Layout");
  const stop = () => { fg?.stop(); fg = null; };
  const draw = () => {
    tipHide(); stop();
    reset.hidden = mode !== "graph"; wrapEl.hidden = mode === "graph";
    if (mode === "graph") { fg = forceGraph(f, ctx); box.appendChild(fg.node); fg.start(); return; }
    wrapEl.replaceChildren(drawFlow(f, ctx)); wrapEl.scrollTo(0, 0);
  };
  const sw = seg([{ key: "strip", label: "Flow Strip" }, { key: "graph", label: "Graph" }], mode, (k) => { mode = k; draw(); }, "View");
  const box = el("div", { class: "fstrip-box no-print" }, [el("div", { class: "fstrip-head" }, [el("h4", { class: "sheet-h" }, "How the Steps Connect"), el("span", { class: "flex gap2", style: "align-items:center" }, [reset, sw.node])]), wrapEl]);
  return { node: box, draw, stop };
}
