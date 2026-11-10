// Dashboard charts as themed SVG: ranked bars (+donut), severity mix, footprint timeline. Every card has zoom, reset and expand; hover tips; clicks open details.
import { el, fmtN } from "../../modules/dom.js";
import { footprintElapsedMinutes, footprintCumulative } from "../../modules/data.js";
import { icon, sv } from "../shell/icons.js";
import { tip, vizTools } from "../shell/kit.js";

let uid = 0;
/** A card with title, view tools and a body; expand pins it over the page with a scrim. onZoom(dir), onReset(), onExpand(on) are optional hooks. */
export function vizCard({ title, sub, extra, onZoom, onReset, onExpand, legend, span = "" }) {
  const body = el("div", { class: "chart-wrap" });
  let expanded = false, scrim = null;
  const tools = vizTools({
    zin: () => onZoom?.(1), zout: () => onZoom?.(-1), reset: () => onReset?.(),
    expand: () => setExpanded(!expanded),
  });
  const subEl = el("p", { class: "sub" }, sub ?? "");
  const card = el("section", { class: `card ${span}`, "aria-label": title }, [
    el("div", { class: "card-head" }, [el("div", {}, [el("h3", {}, title), subEl]), el("div", { class: "flex gap2" }, [extra ?? null, tools.node])]),
    body, legend ? el("div", { class: "legend", style: "margin-top:14px" }, legend) : null,
  ]);
  const onKey = (e) => { if (e.key === "Escape" && expanded) setExpanded(false); };
  function setExpanded(on) {
    expanded = on; card.classList.toggle("viz-expanded", on);
    if (on) { scrim = document.body.appendChild(el("div", { class: "scrim in", style: "z-index:49", onClick: () => setExpanded(false) })); document.addEventListener("keydown", onKey); }
    else { scrim?.remove(); document.removeEventListener("keydown", onKey); }
    tools.exp.setAttribute("aria-label", on ? "Close expanded view" : "Expand");
    onExpand?.(on);
  }
  return { card, body, tools, setSub: (t) => { subEl.textContent = t; }, isExpanded: () => expanded };
}

const num = (n) => fmtN(n);
/** Ranked horizontal bars; zoom narrows or widens how many rows show. rows: [{label, value, route?, note?}] */
export function rankedBarsCard(app, { title, sub, rows, empty }) {
  const total = rows.reduce((a, r) => a + r.value, 0);
  const DEFAULT = Math.min(rows.length, 8);
  let n = DEFAULT, mode = "bar";
  const view = () => (vc.isExpanded() ? rows.length : n);
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Chart type" }, [["bar", "Bar"], ["donut", "Donut"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); draw(); } }, t)));
  const vc = vizCard({ title, sub, extra: seg,
    onZoom: (d) => { n = d > 0 ? Math.max(3, Math.ceil(n / 2)) : Math.min(rows.length, n * 2); draw(); },
    onReset: () => { n = DEFAULT; draw(); }, onExpand: () => draw() });
  if (!rows.length) { vc.body.appendChild(el("p", { class: "empty-state" }, empty ?? "Nothing collected.")); vc.tools.node.hidden = seg.hidden = true; return vc.card; }
  const max = Math.max(1, ...rows.map((r) => r.value)), logMax = Math.log10(max + 1);
  function draw() {
    const shownRows = rows.slice(0, view());
    vc.setSub(`${sub ? sub + " " : ""}Showing ${shownRows.length} of ${rows.length}.`);
    vc.tools.zin.disabled = n <= 3 && !vc.isExpanded(); vc.tools.zout.disabled = vc.tools.reset.disabled = n >= rows.length && !vc.isExpanded() && n === DEFAULT;
    if (mode === "donut") return vc.body.replaceChildren(donut(shownRows));
    vc.body.replaceChildren(el("div", { class: "rows-scroll" }, shownRows.map((r) => {
      const w = Math.max(2, (Math.log10(r.value + 1) / logMax) * 100);
      const b = el(r.route ? "button" : "div", { class: "bar-row", style: "grid-template-columns:minmax(120px,220px) 1fr 72px;width:100%;text-align:left", ...(r.route ? { type: "button", onClick: () => app.go(r.route) } : {}), "data-i": rows.indexOf(r) }, [
        el("span", { style: "white-space:nowrap;overflow:hidden;text-overflow:ellipsis" }, r.label), el("span", { class: "track" }, el("i", { style: `width:${w}%` })), el("span", { class: "val" }, num(r.value))]);
      return b;
    })));
  }
  const donut = (rs) => {
    const R = 86, cx = 110, cy = 110, sum = rs.reduce((a, r) => a + r.value, 0) || 1;
    let a0 = -Math.PI / 2;
    const tints = rs.map((_, i) => `color-mix(in srgb, var(--tint) ${100 - Math.round((i / Math.max(1, rs.length)) * 70)}%, var(--canvas-raised))`);
    const arcs = rs.map((r, i) => {
      const a1 = a0 + (r.value / sum) * Math.PI * 2 - 0.012, large = a1 - a0 > Math.PI ? 1 : 0;
      const p = (rr, a) => `${(cx + rr * Math.cos(a)).toFixed(2)} ${(cy + rr * Math.sin(a)).toFixed(2)}`;
      const path = sv("path", { d: `M${p(R, a0)}A${R} ${R} 0 ${large} 1 ${p(R, a1)}L${p(R - 28, a1)}A${R - 28} ${R - 28} 0 ${large} 0 ${p(R - 28, a0)}Z`, fill: tints[i], "data-i": rows.indexOf(r), tabindex: "0", style: "cursor:pointer" });
      a0 += (r.value / sum) * Math.PI * 2; return path;
    });
    const svg = sv("svg", { class: "chart", viewBox: "0 0 220 220", style: "max-width:260px;margin:0 auto", role: "img", "aria-label": `${title} as a donut` }, [...arcs, sv("text", { x: cx, y: cy + 4, "text-anchor": "middle", style: "font-size:16px;font-weight:650;fill:var(--label-1)" }, num(sum))]);
    svg.addEventListener("click", (e) => { const r = rows[+e.target.dataset?.i]; if (r?.route) app.go(r.route); });
    const legend = el("div", { class: "legend", style: "flex-direction:column;gap:6px" }, rs.map((r, i) => el("span", {}, [el("i", { style: `background:${tints[i]}` }), `${r.label} `, el("b", { class: "num c-2" }, `${num(r.value)} (${Math.round((r.value / sum) * 100)}%)`)])));
    return el("div", { class: "flex gap6", style: "align-items:center;flex-wrap:wrap" }, [svg, legend]);
  };
  tip.bind(vc.body, "[data-i]", (t) => { const r = rows[+t.dataset.i]; return r && { title: r.label, rows: [["Facts", num(r.value)], ["Share of all", `${((r.value / (total || 1)) * 100).toFixed(1)}%`]], note: r.route ? "Click to open" : r.note }; });
  draw();
  return vc.card;
}

const TIERS = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];
/** Severity mix by module: stacked horizontal bars (Critical hatched), or one overall donut. byModule: [{label, id, low, medium, high, critical}] */
export function severityCard(app, { byModule, overall }) {
  const id = ++uid;
  let mode = "bar", n = Math.min(byModule.length, 10);
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Chart type" }, [["bar", "Stacked bar"], ["donut", "Donut"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); draw(); } }, t)));
  const dflt = n;
  const vc = vizCard({ title: "Severity mix", sub: "Findings by tier, per module.", extra: seg,
    legend: [["critical", "Critical", "background:var(--hatch-ioc)"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]].map(([k, t, st]) => el("span", {}, [el("i", { class: `fill-${k}`, style: st ?? "" }), t])),
    onZoom: (d) => { n = d > 0 ? Math.max(3, Math.ceil(n / 2)) : Math.min(byModule.length, n * 2); draw(); }, onReset: () => { n = dflt; draw(); }, onExpand: () => draw() });
  const totalAll = overall.reduce((a, [, c]) => a + c, 0);
  if (!totalAll) { vc.body.appendChild(el("p", { class: "empty-state" }, "No facts were scored this scan.")); vc.tools.node.hidden = seg.hidden = true; return vc.card; }
  const fill = (k) => (k === "critical" ? `url(#hatch${id})` : `var(--sev-${k})`);
  function draw() {
    const rs = byModule.slice(0, vc.isExpanded() ? byModule.length : n);
    vc.setSub(`Findings by tier, per module. ${totalAll > 0 ? `${num(totalAll)} facts carry a tier.` : ""}`);
    if (mode === "donut") {
      const R = 78, cx = 110, cy = 110; let a0 = -Math.PI / 2;
      const arcs = overall.map(([name, c], i) => { const k = name.toLowerCase(); if (!c) return null; const a1 = a0 + (c / totalAll) * Math.PI * 2 - 0.012, large = a1 - a0 > Math.PI ? 1 : 0, p = (rr, a) => `${(cx + rr * Math.cos(a)).toFixed(2)} ${(cy + rr * Math.sin(a)).toFixed(2)}`; const path = sv("path", { d: `M${p(R, a0)}A${R} ${R} 0 ${large} 1 ${p(R, a1)}L${p(R - 26, a1)}A${R - 26} ${R - 26} 0 ${large} 0 ${p(R - 26, a0)}Z`, fill: fill(k), "data-t": k, tabindex: "0" }); a0 += (c / totalAll) * Math.PI * 2; void i; return path; });
      return vc.body.replaceChildren(sv("svg", { class: "chart", viewBox: "0 0 220 220", style: "max-width:260px;margin:0 auto", role: "img", "aria-label": "Severity mix donut" }, [hatchDefs(id), ...arcs.filter(Boolean), sv("text", { x: cx, y: cy + 4, "text-anchor": "middle", style: "font-size:16px;font-weight:650;fill:var(--label-1)" }, num(totalAll))]));
    }
    const L = 170, W = Math.max(360, vc.body.clientWidth || 560), rowH = 30, H = rs.length * rowH + 8;
    const mx = Math.max(1, ...rs.map((r) => r.low + r.medium + r.high + r.critical));
    const kids = [hatchDefs(id)];
    rs.forEach((r, i) => {
      let x = L; const y = 4 + i * rowH;
      kids.push(sv("text", { x: L - 10, y: y + 17, "text-anchor": "end", style: "fill:var(--label-2);font-size:12px" }, r.label.length > 26 ? `${r.label.slice(0, 25)}…` : r.label));
      for (const [k] of TIERS) { if (!r[k]) continue; const w = Math.max(3, (r[k] / mx) * (W - L - 60)); kids.push(sv("rect", { x, y: y + 5, width: w, height: 16, rx: 3, fill: fill(k), stroke: k === "critical" ? "var(--sev-critical)" : null, "data-m": i, "data-t": k, tabindex: "0", style: "cursor:pointer" })); x += w + 1.5; }
      kids.push(sv("text", { x: x + 6, y: y + 17, style: "font-size:11px" }, num(r.low + r.medium + r.high + r.critical)));
    });
    const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Severity mix per module, stacked" }, kids);
    svg.addEventListener("click", (e) => { const m = rs[+e.target.dataset?.m]; if (m) app.go(`#/m/${encodeURIComponent(m.id)}`); });
    vc.body.replaceChildren(svg);
  }
  window.addEventListener("resize", () => vc.card.isConnected && mode === "bar" && draw());
  tip.bind(vc.body, "[data-t]", (t) => { const k = t.dataset.t, m = t.dataset.m != null ? byModule[+t.dataset.m] : null; const c = m ? m[k] : overall.find(([name]) => name.toLowerCase() === k)[1]; return { title: `${TIERS.find(([x]) => x === k)[1]}${m ? `: ${m.label}` : ""}`, rows: [[`${num(c)} facts`, `${((c / (m ? m.low + m.medium + m.high + m.critical : totalAll)) * 100).toFixed(0)}%`, k]], note: m ? "Click to open this module" : null }; });
  requestAnimationFrame(draw);
  return vc.card;
}
const hatchDefs = (id) => sv("defs", {}, sv("pattern", { id: `hatch${id}`, width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, [sv("rect", { width: 6, height: 6, fill: "var(--sev-critical-fill)" }), sv("rect", { width: 3, height: 6, fill: "var(--sev-critical)" })]));

const KINDS = [["CliChild", "Child process", "circle"], ["Elevation", "Elevation", "diamond"], ["TargetMount", "Target mount", "square"], ["Network", "Network", "tri"], ["Other", "Other", "ring"]];
const mark = (shape, x, y, s, extra) => {
  const a = { ...extra, "data-e": extra["data-e"] };
  if (shape === "diamond") return sv("rect", { ...a, x: x - s, y: y - s, width: s * 2, height: s * 2, transform: `rotate(45 ${x} ${y})`, rx: 2 });
  if (shape === "square") return sv("rect", { ...a, x: x - s, y: y - s, width: s * 2, height: s * 2, rx: 2 });
  if (shape === "tri") return sv("path", { ...a, d: `M${x} ${y - s - 1}L${x + s + 1} ${y + s}L${x - s - 1} ${y + s}Z` });
  if (shape === "ring") return sv("circle", { ...a, cx: x, cy: y, r: s, fill: "none", stroke: "var(--tint)", "stroke-width": 2 });
  return sv("circle", { ...a, cx: x, cy: y, r: s });
};
/** Footprint timeline: every logged action on a lane per kind (or the running total), drag to zoom a span of the scan. */
export function footprintCard(app) {
  const meta = app.meta, entries = footprintElapsedMinutes(app.footprint, meta.ScanStartUtc);
  const dur = Math.max(0.5, (Date.parse(meta.ScanEndUtc) - Date.parse(meta.ScanStartUtc)) / 60000 || Math.max(0.5, ...entries.map((e) => e.elapsedMinutes)));
  let a = 0, b = dur, mode = "lanes";
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Chart type" }, [["lanes", "By kind"], ["total", "Running total"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === e.currentTarget))); draw(); } }, t)));
  const zoom = (f) => { const c = (a + b) / 2, half = Math.max(dur / 200, ((b - a) * f) / 2); a = Math.max(0, c - half); b = Math.min(dur, c + half); if (b - a >= dur * 0.98) { a = 0; b = dur; } draw(); };
  const vc = vizCard({ title: "Footprint timeline", sub: "", extra: seg, onZoom: (d) => zoom(d > 0 ? 0.5 : 2), onReset: () => { a = 0; b = dur; draw(); }, onExpand: () => draw(),
    legend: [...KINDS.map(([k, t]) => el("span", {}, t)), el("span", { class: "c-3" }, "Drag across the chart to zoom. Hover a mark for what the tool did.")] });
  if (!entries.length) { vc.body.appendChild(el("p", { class: "empty-state" }, "No footprint entries were logged.")); vc.tools.node.hidden = seg.hidden = true; return vc.card; }
  const cum = footprintCumulative(entries);
  let svgEl = null, W = 1000, sx = null;
  function draw() {
    W = vc.body.clientWidth || W;
    const L = mode === "lanes" ? 108 : 40, T = 10, B = 30, rowH = 34, H = mode === "lanes" ? KINDS.length * rowH + T + B : (vc.isExpanded() ? 380 : 230);
    const X = (m) => L + ((m - a) / (b - a)) * (W - L - 14);
    const kids = [];
    for (let i = 0; i <= 5; i++) { const m = a + ((b - a) * i) / 5, x = X(m); kids.push(sv("line", { class: "grid-line", x1: x, x2: x, y1: T, y2: H - B }), sv("text", { x, y: H - 10, "text-anchor": "middle" }, `${m.toFixed(m < 10 ? 1 : 0)} min`)); }
    const vis = entries.filter((e) => e.elapsedMinutes >= a && e.elapsedMinutes <= b);
    if (mode === "lanes") {
      KINDS.forEach(([k, t], i) => kids.push(sv("text", { x: L - 12, y: T + i * rowH + rowH / 2 + 4, "text-anchor": "end", style: "fill:var(--label-2);font-size:12px" }, t), sv("line", { class: "grid-line", x1: L, x2: W - 14, y1: T + (i + 1) * rowH, y2: T + (i + 1) * rowH })));
      for (const e of vis) { const i = Math.max(0, KINDS.findIndex(([k]) => k === e.Kind)); kids.push(mark(KINDS[i][2], X(e.elapsedMinutes), T + i * rowH + rowH / 2, 5, { fill: "var(--tint)", "fill-opacity": ".8", tabindex: "0", "data-e": String(entries.indexOf(e)), style: "cursor:pointer" })); }
      vc.setSub(`${fmtN(vis.length)} of ${fmtN(entries.length)} actions in view, ${a.toFixed(1)} to ${b.toFixed(1)} minutes into the scan.`);
    } else {
      const top = entries.length, Y = (v) => T + (H - B - T) * (1 - v / top);
      for (let i = 0; i <= 4; i++) { const v = Math.round((top * i) / 4); kids.push(sv("line", { class: "grid-line", x1: L, x2: W - 14, y1: Y(v), y2: Y(v) }), sv("text", { x: L - 8, y: Y(v) + 4, "text-anchor": "end" }, num(v))); }
      let d = `M${X(cum[0].x)} ${Y(0)}`; cum.forEach((p, i) => { d += `H${X(p.x)}V${Y(p.y)}`; void i; });
      d += `H${X(b)}`;
      kids.push(sv("path", { d, fill: "none", stroke: "var(--tint)", "stroke-width": 2, "stroke-linejoin": "round" }));
      vc.setSub(`${fmtN(entries.length)} actions logged over ${dur.toFixed(1)} minutes.`);
    }
    kids.push(sv("rect", { id: `sel${uid}`, class: "sel-rect", y: T, height: H - B - T, width: 0, rx: 4 }));
    svgEl = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": "Footprint of what the tool did during the scan" }, kids);
    vc.body.replaceChildren(svgEl);
    vc.tools.zin.disabled = b - a < dur / 150; vc.tools.zout.disabled = vc.tools.reset.disabled = a === 0 && b === dur;
    // drag across the chart to zoom to that span
    const at = (ev) => { const r = svgEl.getBoundingClientRect(); return a + ((((ev.clientX - r.left) / r.width) * W - L) / (W - L - 14)) * (b - a); };
    svgEl.addEventListener("pointerdown", (ev) => { sx = at(ev); svgEl.setPointerCapture(ev.pointerId); });
    svgEl.addEventListener("pointermove", (ev) => { if (sx == null) return; const s = svgEl.querySelector(".sel-rect"), x0 = X(Math.min(sx, at(ev))), x1 = X(Math.max(sx, at(ev))); s.setAttribute("x", x0); s.setAttribute("width", Math.max(0, x1 - x0)); tip.hide(); });
    svgEl.addEventListener("pointerup", (ev) => { if (sx == null) return; const e0 = Math.max(0, Math.min(sx, at(ev))), e1 = Math.min(dur, Math.max(sx, at(ev))); sx = null; if (e1 - e0 > dur / 300) { a = e0; b = e1; } draw(); });
  }
  tip.bind(vc.body, "[data-e]", (t) => { const e = entries[+t.dataset.e]; return e && { title: `${KINDS.find(([k]) => k === e.Kind)?.[1] ?? e.Kind}, ${e.elapsedMinutes.toFixed(1)} min in`, rows: [["Module", e.ModuleId ?? ""]], note: e.Detail }; });
  requestAnimationFrame(draw);
  window.addEventListener("resize", () => vc.card.isConnected && draw());
  return vc.card;
}
void icon;
