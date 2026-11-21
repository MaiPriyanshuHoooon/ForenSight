// Flow strip for one finding: one box per distinct act in step order, with its count and date range. Drawn at 100%, never scaled down; it pans by drag or scroll.
import { S, SEV, tipShow, tipHide, el, seg, ico } from "./evkit.js";
import { NO_TIME } from "../../modules/correlation-flow.js";
import { ellipsize } from "../../modules/correlation-ui.js";
import { groupActs, rangeText, listMechs, actSentence, gapText } from "../../modules/correlation-acts.js";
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
const MINBW = 190, GAP = 112, X0 = 16, Y0 = 16, ROW = 56;

/** ctx: width() (the room to draw in), stepOn(s), openStep(f, s), focusAct(f, act), factOf(f, s). One box per distinct act in time order: its date, then a short sentence; arrows carry the wait between boxes. Long stories wrap onto further rows at 100%. */
export function drawFlow(f, ctx) {
  FAM = getComputedStyle(document.body).fontFamily;
  const acts = groupActs(f.steps, stepName, ctx.factOf && ((s) => ctx.factOf(f, s))), col = SEV[f.tier];
  // as many boxes per row as fit; every box takes an equal share of the row, so the rows fill the panel
  const avail = Math.max(MINBW, (ctx.width?.() || 960) - X0 * 2), per = Math.max(1, Math.floor((avail + GAP) / (MINBW + GAP))), rows = Math.ceil(acts.length / per);
  const BW = Math.floor((avail - (per - 1) * GAP) / per);
  const texts = acts.map(actSentence), wrapped = texts.map((t) => wrap(t, BW - 24, 12.5, Infinity));
  const BH = Math.max(66, 38 + 15 * Math.max(...wrapped.map((l) => l.length), 1));
  const W = X0 * 2 + per * BW + (per - 1) * GAP, H = Y0 * 2 + rows * BH + (rows - 1) * ROW;
  const svg = S("svg", { class: "gv-flowsvg", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Story: ${ctx.title ?? f.title}` });
  svg.dataset.w = W; svg.dataset.h = H;
  const pos = (i) => ({ x: X0 + (i % per) * (BW + GAP), y: Y0 + Math.floor(i / per) * (BH + ROW) });
  const head = (x, y, dx, dy) => S("path", { d: `M${x - 6 * dx - 4 * dy} ${y - 6 * dy - 4 * dx}L${x} ${y}L${x - 6 * dx + 4 * dy} ${y - 6 * dy + 4 * dx}`, fill: "none", stroke: col, "stroke-opacity": 0.8, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" });
  const line = (d) => S("path", { d, fill: "none", stroke: col, "stroke-opacity": 0.6, "stroke-width": 1.6, "stroke-linejoin": "round" });
  // two chevrons travel along each arrow at the graph's 26 px/s; hidden in print and under reduced motion (graphs.css)
  const flowing = (d, len) => [0, 1].map((k) => S("path", { class: "gv-chev", d: "M-3.5 -3.5L0 0L-3.5 3.5", fill: "none", stroke: col, "stroke-width": 1.6, "stroke-linecap": "round", "stroke-linejoin": "round" },
    [S("animateMotion", { path: d, dur: `${(len / 26).toFixed(2)}s`, begin: `-${((k * len) / 52).toFixed(2)}s`, repeatCount: "indefinite", rotate: "auto" })]));
  acts.forEach((a, i) => {
    const { x, y } = pos(i), cy = y + BH / 2, on = a.steps.some(ctx.stepOn), g = S("g", { opacity: on ? 1 : 0.25 }), lines = wrapped[i];
    g.append(S("rect", { x, y, width: BW, height: BH, rx: 8, fill: "var(--fill-1, var(--fill-2))", stroke: "var(--hairline-strong)" }));
    g.appendChild(S("text", { x: x + 12, y: y + 20, fill: "var(--label-3)", "font-size": 11 }, a.first == null ? NO_TIME : rangeText(a.first, a.last)));
    const t = S("text", { x: x + 12, y: y + 40, fill: "var(--label-1)", "font-size": 12.5 });
    lines.forEach((l, li) => t.appendChild(S("tspan", li ? { x: x + 12, dy: 15 } : {}, li < lines.length - 1 ? `${l} ` : l)));
    g.appendChild(t);
    if (i < acts.length - 1) {
      const gap = gapText(a.last ?? a.first, acts[i + 1].first), n = pos(i + 1), label = (lx, ly) => gap && g.appendChild(S("text", { x: lx, y: ly, fill: "var(--label-2)", "font-size": 11, "text-anchor": "middle" }, gap));
      if (n.y === y) { const x1 = x + BW + 8, x2 = n.x - 8, d = `M${x1} ${cy}L${x2} ${cy}`; g.append(line(d), head(x2, cy, 1, 0), ...flowing(`M${x1} ${cy}L${x2 - 8} ${cy}`, x2 - 8 - x1)); label((x1 + x2) / 2, cy - 8); }
      else { const sx = x + BW / 2, ex = n.x + BW / 2, my = y + BH + ROW / 2, d = `M${sx} ${y + BH + 4}L${sx} ${my}L${ex} ${my}L${ex} ${n.y - 8}`; g.append(line(d), head(ex, n.y - 6, 0, 1), ...flowing(`M${sx} ${y + BH + 4}L${sx} ${my}L${ex} ${my}L${ex} ${n.y - 14}`, (my - y - BH - 4) + Math.abs(ex - sx) + (n.y - 14 - my))); label((sx + ex) / 2, my - 7); }
    }
    svg.appendChild(g);
    const one = a.steps.length === 1, open = () => (one ? ctx.openStep(f, a.steps[0]) : ctx.focusAct(f, a));
    const hit = S("rect", { x, y, width: BW, height: BH, fill: "transparent", tabindex: "0", role: "button", "data-hit": "", "aria-label": `${texts[i]}. ${one ? "Open artifact" : "Show every occurrence"}` });
    hit.addEventListener("pointermove", (e) => { wide(true); tipShow(e, texts[i], [["Occurrences", String(a.n)], ["Recorded In", listMechs(a.mechs)], ["First", a.first == null ? NO_TIME : rangeText(a.first)], ["Last", a.last == null ? NO_TIME : rangeText(a.last)]]); });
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
  const wrapEl = el("div", { class: "gv-flowwrap fstrip", tabindex: "0", "aria-label": "Story of the finding" });
  let pan = null, mode = "strip", fg = null, lastW = 0;
  wrapEl.addEventListener("pointerdown", (e) => { if (e.button !== 0 || e.target.closest?.("[data-hit]")) return; pan = { x: e.clientX, y: e.clientY, l: wrapEl.scrollLeft, t: wrapEl.scrollTop }; wrapEl.setPointerCapture?.(e.pointerId); wrapEl.classList.add("ev-panning"); });
  wrapEl.addEventListener("pointermove", (e) => { if (pan) { wrapEl.scrollLeft = pan.l - (e.clientX - pan.x); wrapEl.scrollTop = pan.t - (e.clientY - pan.y); } });
  const end = () => { pan = null; wrapEl.classList.remove("ev-panning"); };
  wrapEl.addEventListener("pointerup", end); wrapEl.addEventListener("pointercancel", end);
  // the graph's zoom group floats in its frame's top-right corner, in the same style as the other charts' zoom controls
  const tool = (icon, label, fn) => el("button", { type: "button", title: label, "aria-label": label, onClick: fn }, [ico(icon)]);
  let frame = null;
  const stop = () => { fg?.stop(); fg = null; frame?.remove(); frame = null; };
  const draw = () => {
    tipHide(); stop();
    wrapEl.hidden = mode === "graph";
    if (mode === "graph") {
      fg = forceGraph(f, ctx);
      frame = el("div", { class: "gv-frame" }, [fg.node, el("div", { class: "viz-tools gv-zoom" }, [tool("plus", "Zoom In", () => fg?.zoom(1.3)), tool("minus", "Zoom Out", () => fg?.zoom(1 / 1.3)), tool("reset", "Reset", () => fg?.reset())])]);
      box.appendChild(frame); fg.start(); return;
    }
    wrapEl.replaceChildren(drawFlow(f, { ...ctx, width: () => wrapEl.clientWidth })); wrapEl.scrollTo(0, 0); lastW = wrapEl.clientWidth;
  };
  const sw = seg([{ key: "strip", label: "Story" }, { key: "graph", label: "Graph" }], mode, (k) => { mode = k; draw(); }, "View");
  const box = el("div", { class: "fstrip-box no-print" }, [el("div", { class: "fstrip-head" }, [el("h4", { class: "sheet-h" }, "What Happened"), sw.node]), wrapEl]);
  // a resized panel re-wraps the story
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(() => { if (mode === "strip" && wrapEl.isConnected && Math.abs(wrapEl.clientWidth - lastW) > 24) draw(); }).observe(wrapEl);
  return { node: box, draw, stop };
}
