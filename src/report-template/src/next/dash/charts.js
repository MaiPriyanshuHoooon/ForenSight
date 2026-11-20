// Dashboard charts as themed SVG: ranked bars (+donut), severity mix, footprint timeline. Every card has zoom, reset and expand; hover tips; clicks open details.
import { el, fmtN } from "../../modules/dom.js";
import { footprintElapsedMinutes, footprintCumulative } from "../../modules/data.js";
import { icon, sv } from "../shell/icons.js";
import { tip, vizTools } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";

let uid = 0;
// one shared resize/route listener; a card that left the page is dropped, so a dashboard visit leaves nothing behind
const resizers = new Set();
let resizerOn = false;
const prune = () => { for (const x of [...resizers]) if (!x.card.isConnected && (x.seen || performance.now() - x.t0 > 3000)) resizers.delete(x); };
function onResize(card, fn) {
  const r = { card, fn, seen: false, t0: performance.now() }; resizers.add(r); setTimeout(() => { r.seen ||= card.isConnected; }, 1000);
  if (resizerOn) return; resizerOn = true;
  window.addEventListener("hashchange", () => setTimeout(prune, 0));
  window.addEventListener("resize", () => { for (const x of [...resizers]) { if (x.card.isConnected) { x.seen = true; x.fn(); } } prune(); });
}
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
    el("div", { class: "card-head" }, [el("div", {}, [el("h3", {}, title), subEl]), tools.node]),
    extra ? el("div", { class: "viz-controls", style: "display:flex;gap:8px;flex-wrap:wrap;margin:-6px 0 14px" }, extra) : null,
    body, legend ? el("div", { class: "legend", style: "margin-top:14px" }, legend) : null,
  ]);
  const onKey = (e) => { if (e.key === "Escape" && expanded) setExpanded(false); };
  let home = null;
  function setExpanded(on) {
    if (on === expanded) return;
    expanded = on; card.classList.toggle("viz-expanded", on);
    if (on) { home = document.createComment("viz"); card.replaceWith(home); scrim = el("div", { class: "scrim in", style: "z-index:49", onClick: () => setExpanded(false) }); document.body.append(scrim, card); document.addEventListener("keydown", onKey); } // card moves to body so no stacking context puts the scrim over it
    else { scrim?.remove(); home?.replaceWith(card); home = null; document.removeEventListener("keydown", onKey); }
    tools.exp.replaceChildren(icon(on ? "x" : "expand"));
    tools.exp.setAttribute("aria-label", on ? "Close Expanded View" : "Expand");
    onExpand?.(on);
  }
  return { card, body, tools, setSub: (t) => { subEl.textContent = t; }, isExpanded: () => expanded };
}

const num = (n) => fmtN(n);
const modTint = (i, n) => `color-mix(in srgb, var(--tint) ${100 - Math.round((i / Math.max(1, n)) * 62)}%, var(--canvas-raised))`;

/** Squarified treemap layout; items [{v, ...}] sorted by v descending. */
function squarify(items, x, y, w, h) {
  const out = [], total = items.reduce((a, i) => a + i.v, 0) || 1;
  let rest = items.map((i) => ({ ...i, a: (i.v / total) * w * h }));
  const worst = (row, s) => { const sum = row.reduce((a, i) => a + i.a, 0), mx = Math.max(...row.map((i) => i.a)), mn = Math.min(...row.map((i) => i.a)); return Math.max((s * s * mx) / (sum * sum), (sum * sum) / (s * s * mn)); };
  while (rest.length) {
    const s = Math.min(w, h); let row = [rest[0]], k = 1;
    while (k < rest.length) { const nx = row.concat(rest[k]); if (worst(nx, s) <= worst(row, s)) { row = nx; k++; } else break; }
    const sum = row.reduce((a, i) => a + i.a, 0);
    if (w >= h) { const cw = sum / h; let yy = y; for (const i of row) { const ih = i.a / cw; out.push({ ...i, x, y: yy, w: cw, h: ih }); yy += ih; } x += cw; w -= cw; }
    else { const ch = sum / w; let xx = x; for (const i of row) { const iw = i.a / ch; out.push({ ...i, x: xx, y, w: iw, h: ch }); xx += iw; } y += ch; h -= ch; }
    rest = rest.slice(row.length);
  }
  return out;
}

/** Ranked horizontal bars (or donut, and treemap / sunburst when rows carry a module) of COMPLETE counts; rows: [{label, value, shown?, module?, route?, note?}] */
export function rankedBarsCard(app, { title, sub, rows, empty, hier = false, defaultN = 8 }) {
  const total = rows.reduce((a, r) => a + r.value, 0);
  const DEFAULT = Math.min(rows.length, defaultN);
  let n = DEFAULT, mode = "bar", scale = "linear", all = false;
  const types = [["bar", "Bar"], ["donut", "Donut"], ...(hier ? [["treemap", "Treemap"], ["sunburst", "Sunburst"]] : [])];
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Chart type" }, types.map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); scaleSeg.hidden = mode !== "bar"; draw(); } }, t)));
  const scaleSeg = el("div", { class: "seg", role: "group", "aria-label": "Bar scale" }, [["linear", "Linear"], ["log", "Log"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === scale), onClick: (e) => { scale = k; scaleSeg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); draw(); } }, t)));
  const view = () => (all || vc.isExpanded() ? rows.length : n);
  const moreBtn = el("button", { type: "button", class: "chip", style: "margin-top:10px", onClick: () => { all = !all; draw(); } });
  const vc = vizCard({ title, sub, extra: el("div", { class: "flex gap2" }, [scaleSeg, seg]),
    onZoom: (d) => { all = false; n = d > 0 ? Math.max(3, Math.ceil(n / 2)) : Math.min(rows.length, n * 2); draw(); },
    onReset: () => { n = DEFAULT; all = false; draw(); }, onExpand: () => draw() });
  if (!rows.length) { vc.body.appendChild(el("p", { class: "empty-state" }, empty ?? "No artefacts recorded.")); vc.tools.node.hidden = seg.hidden = scaleSeg.hidden = true; return vc.card; }
  const max = Math.max(1, ...rows.map((r) => r.value)), logMax = Math.log10(max + 1);
  const trimmed = rows.some((r) => r.shown != null && r.shown < r.value);
  const idx = (r) => rows.indexOf(r);
  function draw() {
    const rs = rows.slice(0, view());
    vc.setSub(`${sub ? sub + " " : ""}${mode === "treemap" || mode === "sunburst" ? `All ${rows.length} shown.` : `Showing ${rs.length} of ${rows.length}.`}${trimmed ? " Counts include artefacts held only in facts.json." : ""}`);
    vc.tools.zin.disabled = (n <= 3 && !all) || mode !== "bar" && mode !== "donut"; vc.tools.zout.disabled = vc.tools.reset.disabled = (n >= rows.length || n === DEFAULT) && !all && n === DEFAULT || mode === "treemap" || mode === "sunburst";
    moreBtn.hidden = rows.length <= DEFAULT || mode === "treemap" || mode === "sunburst";
    moreBtn.textContent = all ? `Show Top ${DEFAULT}` : `Show All ${rows.length}`;
    const body = mode === "donut" ? donut(rs) : mode === "treemap" ? treemap() : mode === "sunburst" ? sunburst() : bars(rs);
    vc.body.replaceChildren(body, moreBtn);
  }
  const bars = (rs) => el("div", { class: "rows-scroll" }, rs.map((r) => {
    const w = scale === "log" ? Math.max(2, (Math.log10(r.value + 1) / logMax) * 100) : Math.max(1.5, (r.value / max) * 100);
    const short = r.shown != null && r.shown < r.value;
    return el(r.route ? "button" : "div", { class: "bar-row", style: "grid-template-columns:minmax(120px,230px) 1fr 132px;width:100%;text-align:left;height:auto;min-height:30px", ...(r.route ? { type: "button", onClick: () => app.go(r.route) } : {}), "data-i": idx(r) }, [
      el("span", { style: "white-space:nowrap;overflow:hidden;text-overflow:ellipsis" }, cleanText(r.label)), el("span", { class: "track" }, el("i", { style: `width:${w}%` })),
      el("span", { class: "val" }, [num(r.value), short ? el("span", { class: "t-caption c-3", style: "display:block" }, `${num(r.shown)} in this report`) : null])]);
  }));
  const arcPath = (cx, cy, r0, r1, a0, a1) => { const p = (rr, a) => `${(cx + rr * Math.cos(a)).toFixed(2)} ${(cy + rr * Math.sin(a)).toFixed(2)}`, big = a1 - a0 > Math.PI ? 1 : 0; return `M${p(r1, a0)}A${r1} ${r1} 0 ${big} 1 ${p(r1, a1)}L${p(r0, a1)}A${r0} ${r0} 0 ${big} 0 ${p(r0, a0)}Z`; };
  const donut = (rs) => {
    const R = 86, cx = 110, cy = 110, sum = rs.reduce((a, r) => a + r.value, 0) || 1;
    let a0 = -Math.PI / 2;
    const arcs = rs.map((r, i) => { const a1 = a0 + (r.value / sum) * Math.PI * 2 - 0.012; const p = sv("path", { d: arcPath(cx, cy, R - 28, R, a0, Math.max(a0 + 0.01, a1)), fill: modTint(i, rs.length), "data-i": idx(r), tabindex: "0", style: "cursor:pointer" }); a0 += (r.value / sum) * Math.PI * 2; return p; });
    const svg = sv("svg", { class: "chart", viewBox: "0 0 220 220", style: "max-width:260px;margin:0 auto", role: "img", "aria-label": `${title} as a donut` }, [...arcs, sv("text", { x: cx, y: cy + 4, "text-anchor": "middle", style: "font-size:16px;font-weight:650;fill:var(--label-1)" }, num(sum))]);
    svg.addEventListener("click", (e) => { const r = rows[+e.target.dataset?.i]; if (r?.route) app.go(r.route); });
    return el("div", { class: "flex gap6", style: "align-items:center;flex-wrap:wrap" }, [svg, el("div", { class: "legend", style: "flex-direction:column;gap:6px" }, rs.map((r, i) => el("span", {}, [el("i", { style: `background:${modTint(i, rs.length)}` }), `${cleanText(r.label)} `, el("b", { class: "num c-2" }, `${num(r.value)} (${Math.round((r.value / sum) * 100)}%)`)])))]);
  };
  const mods = () => [...new Set(rows.map((r) => r.module ?? ""))];
  const treemap = () => {
    const W = Math.max(400, vc.body.clientWidth || 900), H = vc.isExpanded() ? 560 : 380, m = mods();
    const items = rows.filter((r) => r.value > 0).slice().sort((a, b) => b.value - a.value).map((r) => ({ v: r.value, r }));
    const cells = squarify(items, 0, 0, W, H);
    const kids = cells.map((c) => sv("g", { "data-i": idx(c.r), tabindex: "0", style: "cursor:pointer" }, [sv("rect", { x: c.x + 1, y: c.y + 1, width: Math.max(0, c.w - 2), height: Math.max(0, c.h - 2), rx: 5, fill: modTint(m.indexOf(c.r.module ?? ""), m.length), "fill-opacity": ".85", stroke: "var(--canvas)" }), c.w > 70 && c.h > 28 ? sv("text", { x: c.x + 8, y: c.y + 17, style: "fill:var(--label-1);font-size:11px;font-weight:560" }, cleanText(c.r.label).slice(0, Math.floor(c.w / 7))) : null, c.w > 70 && c.h > 44 ? sv("text", { x: c.x + 8, y: c.y + 32, style: "fill:var(--label-2);font-size:10px" }, num(c.r.value)) : null]));
    const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${title} as a treemap: area is artefact count, colour is module` }, kids);
    svg.addEventListener("click", (e) => { const r = rows[+e.target.closest("[data-i]")?.dataset.i]; if (r?.route) app.go(r.route); });
    return svg;
  };
  const sunburst = () => {
    const cx = 230, cy = 230, m = mods(), sums = m.map((k) => rows.filter((r) => (r.module ?? "") === k).reduce((a, r) => a + r.value, 0)), all2 = sums.reduce((a, b) => a + b, 0) || 1;
    let a0 = -Math.PI / 2; const kids = [];
    m.forEach((k, mi) => {
      const a1 = a0 + (sums[mi] / all2) * Math.PI * 2;
      kids.push(sv("path", { d: arcPath(cx, cy, 70, 130, a0, Math.max(a0 + 0.01, a1 - 0.006)), fill: modTint(mi, m.length), "data-m": mi, tabindex: "0" }));
      let b0 = a0; for (const r of rows.filter((x) => (x.module ?? "") === k)) { const b1 = b0 + (r.value / all2) * Math.PI * 2; if (b1 - b0 > 0.004) kids.push(sv("path", { d: arcPath(cx, cy, 134, 214, b0, b1 - 0.004), fill: modTint(mi, m.length), "fill-opacity": ".55", "data-i": idx(r), tabindex: "0", style: "cursor:pointer" })); b0 = b1; }
      a0 = a1;
    });
    kids.push(sv("text", { x: cx, y: cy + 5, "text-anchor": "middle", style: "font-size:15px;font-weight:650;fill:var(--label-1)" }, num(all2)));
    const svg = sv("svg", { class: "chart", viewBox: "0 0 460 460", style: "max-width:520px;margin:0 auto", role: "img", "aria-label": `${title} as a sunburst: inner ring is modules, outer ring is artefact types` }, kids);
    svg.addEventListener("click", (e) => { const r = rows[+e.target.dataset?.i]; if (r?.route) app.go(r.route); });
    return svg;
  };
  tip.bind(vc.body, "[data-i],[data-m]", (t) => {
    if (t.dataset.m != null) { const k = mods()[+t.dataset.m]; const v = rows.filter((r) => (r.module ?? "") === k).reduce((a, r) => a + r.value, 0); return { title: k || "Module", rows: [["Artefacts", num(v)], ["Share of Total", `${((v / (total || 1)) * 100).toFixed(1)}%`]] }; }
    const r = rows[+t.dataset.i]; return r && { title: r.label, rows: [["Artefacts Collected", num(r.value)], ...(r.shown != null && r.shown < r.value ? [["In This Report", num(r.shown)]] : []), ["Share of Total", `${((r.value / (total || 1)) * 100).toFixed(1)}%`], ...(r.module ? [["Module", r.module]] : [])], note: r.route ? "Click to open" : r.note };
  });
  scaleSeg.hidden = false;
  requestAnimationFrame(draw);
  return vc.card;
}

const TIERS = [["critical", "Critical"], ["high", "High"], ["medium", "Medium"], ["low", "Low"]];
/** Severity mix by module. Critical is split as the product defines it: encryption (CriticalFde) solid with a lock, live indicator (CriticalIoc) hatched.
 * byModule rows: [{label, id, low, medium, high, critical, fde?, ioc?}]; fde/ioc arrive once the facts decode (refine()). */
export function severityCard(app, { byModule, overall, refine }) {
  const id = ++uid;
  let mode = "bar", n = Math.min(byModule.length, 10);
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Chart type" }, [["bar", "Stacked bar"], ["donut", "Donut"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === e.currentTarget))); draw(); } }, t)));
  const dflt = n, legend = el("div", { class: "legend", style: "margin-top:14px" });
  const vc = vizCard({ title: "Severity Mix", sub: "Findings by severity, per module.", extra: seg,
    onZoom: (d) => { n = d > 0 ? Math.max(3, Math.ceil(n / 2)) : Math.min(byModule.length, n * 2); draw(); }, onReset: () => { n = dflt; draw(); }, onExpand: () => draw() });
  vc.card.appendChild(legend);
  const totalAll = overall.reduce((a, [, c]) => a + c, 0);
  if (!totalAll) { vc.body.appendChild(el("p", { class: "empty-state" }, "No artefacts scored.")); vc.tools.node.hidden = seg.hidden = true; return vc.card; }
  let split = null; // {fde, ioc} totals once known
  const totFde = () => byModule.reduce((a, r) => a + (r.fde ?? 0), 0), totIoc = () => byModule.reduce((a, r) => a + (r.ioc ?? 0), 0);
  const solidCrit = (r) => r.critical - (r.ioc ?? 0), pat = `url(#hatch${id})`;
  const swatch = (k) => el("i", { class: `fill-${k}` });
  function drawLegend() {
    const hasF = totFde() > 0, hasI = totIoc() > 0, plain = byModule.some((r) => r.critical - (r.fde ?? 0) - (r.ioc ?? 0) > 0);
    legend.replaceChildren(
      ...(hasF ? [el("span", {}, [swatch("critical"), icon("lock", ""), "Critical · Encryption"])] : []),
      ...(hasI ? [el("span", {}, [el("i", { style: "background:var(--hatch-ioc)" }), icon("target", ""), "Critical · Live Indicator"])] : []),
      ...((plain || (!hasF && !hasI && overall[3][1] > 0)) ? [el("span", {}, [swatch("critical"), "Critical"])] : []),
      el("span", {}, [swatch("high"), "High"]), el("span", {}, [swatch("medium"), "Medium"]), el("span", {}, [swatch("low"), "Low"]));
    legend.querySelectorAll("svg").forEach((s) => { s.style.cssText = "width:12px;height:12px"; });
  }
  function draw() {
    const rs = byModule.slice(0, vc.isExpanded() ? byModule.length : n);
    vc.setSub(`Findings by severity, per module. ${num(totalAll)} ${totalAll === 1 ? "artefact has" : "artefacts have"} a severity.`);
    drawLegend();
    if (mode === "donut") {
      const R = 78, cx = 110, cy = 110; let a0 = -Math.PI / 2;
      const parts = [["critical-fde", totFde()], ["critical-ioc", totIoc()], ["critical", Math.max(0, overall[3][1] - totFde() - totIoc())], ["high", overall[2][1]], ["medium", overall[1][1]], ["low", overall[0][1]]].filter(([, c]) => c > 0);
      const arcs = parts.map(([k, c]) => { const a1 = a0 + (c / totalAll) * Math.PI * 2 - 0.012, big = a1 - a0 > Math.PI ? 1 : 0, p = (rr, a) => `${(cx + rr * Math.cos(a)).toFixed(2)} ${(cy + rr * Math.sin(a)).toFixed(2)}`; const path = sv("path", { d: `M${p(R, a0)}A${R} ${R} 0 ${big} 1 ${p(R, a1)}L${p(R - 26, a1)}A${R - 26} ${R - 26} 0 ${big} 0 ${p(R - 26, a0)}Z`, fill: k === "critical-ioc" ? pat : `var(--sev-${k.replace("critical-fde", "critical")})`, stroke: k === "critical-ioc" ? "var(--sev-critical)" : null, "data-k": k, "data-c": c, tabindex: "0" }); a0 += (c / totalAll) * Math.PI * 2; return path; });
      return vc.body.replaceChildren(sv("svg", { class: "chart", viewBox: "0 0 220 220", style: "max-width:260px;margin:0 auto", role: "img", "aria-label": "Severity mix donut" }, [hatchDefs(id), ...arcs, sv("text", { x: cx, y: cy + 4, "text-anchor": "middle", style: "font-size:16px;font-weight:650;fill:var(--label-1)" }, num(totalAll))]));
    }
    const L = 170, W = Math.max(360, vc.body.clientWidth || 560), rowH = 30, H = rs.length * rowH + 8;
    const mx = Math.max(1, ...rs.map((r) => r.low + r.medium + r.high + r.critical));
    const kids = [hatchDefs(id)];
    rs.forEach((r, i) => {
      let x = L; const y = 4 + i * rowH;
      kids.push(sv("text", { x: L - 10, y: y + 17, "text-anchor": "end", style: "fill:var(--label-2);font-size:12px" }, cleanText(r.label).length > 26 ? `${cleanText(r.label).slice(0, 25)}…` : cleanText(r.label)));
      const segs = [["critical-solid", solidCrit(r)], ["critical-ioc", r.ioc ?? 0], ["high", r.high], ["medium", r.medium], ["low", r.low]];
      for (const [k, c] of segs) { if (!c) continue; const w = Math.max(3, (c / mx) * (W - L - 60)); kids.push(sv("rect", { x, y: y + 5, width: w, height: 16, rx: 3, fill: k === "critical-ioc" ? pat : `var(--sev-${k === "critical-solid" ? "critical" : k})`, stroke: k === "critical-ioc" ? "var(--sev-critical)" : null, "data-m": i, "data-k": k, "data-c": c, tabindex: "0", style: "cursor:pointer" })); x += w + 1.5; }
      kids.push(sv("text", { x: x + 6, y: y + 17, style: "font-size:11px" }, num(r.low + r.medium + r.high + r.critical)));
    });
    const svg = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Severity mix per module, stacked" }, kids);
    svg.addEventListener("click", (e) => { const m = rs[+e.target.dataset?.m]; if (m) app.go(`#/m/${encodeURIComponent(m.id)}`); });
    vc.body.replaceChildren(svg);
  }
  onResize(vc.card, () => mode === "bar" && draw());
  const NAMES = { "critical-solid": "Critical", "critical-fde": "Critical · Encryption", "critical-ioc": "Critical · Live Indicator", critical: "Critical", high: "High", medium: "Medium", low: "Low" };
  tip.bind(vc.body, "[data-k]", (t) => { const k = t.dataset.k, m = t.dataset.m != null ? byModule[+t.dataset.m] : null, c = +t.dataset.c; const tier = k.startsWith("critical") ? "critical" : k; return { title: `${NAMES[k]}${m ? `: ${m.label}` : ""}`, rows: [[`${num(c)} ${c === 1 ? "artefact" : "artefacts"}`, "", tier]], note: m ? "Click to open this module" : null }; });
  requestAnimationFrame(draw);
  refine?.().then(() => { if (vc.card.isConnected) draw(); }).catch(() => {});
  return vc.card;
}
const hatchDefs = (id) => sv("defs", {}, sv("pattern", { id: `hatch${id}`, width: 6, height: 6, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" }, [sv("rect", { width: 6, height: 6, fill: "var(--sev-critical-fill)" }), sv("rect", { width: 3, height: 6, fill: "var(--sev-critical)" })]));

// each footprint kind has its own mark and theme colour (--cat-N in shell.css); the legend toggles a kind
const KINDS = [["CliChild", "Child Process", "circle", "--cat-1"], ["Elevation", "Elevation", "diamond", "--cat-2"], ["TargetMount", "Target Mount", "square", "--cat-3"], ["Network", "Network", "tri", "--cat-4"], ["Other", "Other", "ring", "--cat-5"]];
const mark = (shape, x, y, s, color, extra) => {
  const a = { ...extra, fill: color, "fill-opacity": ".85" };
  if (shape === "diamond") return sv("rect", { ...a, x: x - s, y: y - s, width: s * 2, height: s * 2, transform: `rotate(45 ${x} ${y})`, rx: 2 });
  if (shape === "square") return sv("rect", { ...a, x: x - s, y: y - s, width: s * 2, height: s * 2, rx: 2 });
  if (shape === "tri") return sv("path", { ...a, d: `M${x} ${y - s - 1}L${x + s + 1} ${y + s}L${x - s - 1} ${y + s}Z` });
  if (shape === "ring") return sv("circle", { ...a, cx: x, cy: y, r: s, fill: "none", stroke: color, "stroke-width": 2 });
  return sv("circle", { ...a, cx: x, cy: y, r: s });
};
const legendMark = (shape, color) => { const svg = sv("svg", { viewBox: "0 0 14 14", style: "width:14px;height:14px;display:inline-block" }, [mark(shape, 7, 7, 4.5, color, {})]); return svg; };

/** Footprint timeline: every logged action on a lane per kind (or the running total), drag to zoom a span; legend items toggle a kind. */
export function footprintCard(app) {
  const meta = app.meta, entries = footprintElapsedMinutes(app.footprint, meta.ScanStartUtc);
  const dur = Math.max(0.5, (Date.parse(meta.ScanEndUtc) - Date.parse(meta.ScanStartUtc)) / 60000 || Math.max(0.5, ...entries.map((e) => e.elapsedMinutes)));
  let a = 0, b = dur, mode = "lanes"; const off = new Set();
  const seg = el("div", { class: "seg", role: "group", "aria-label": "Chart type" }, [["lanes", "By Kind"], ["total", "Running Total"]].map(([k, t]) => el("button", { type: "button", "aria-pressed": String(k === mode), onClick: (e) => { mode = k; seg.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === e.currentTarget))); draw(); } }, t)));
  const zoom = (f) => { const c = (a + b) / 2, half = Math.max(dur / 200, ((b - a) * f) / 2); a = Math.max(0, c - half); b = Math.min(dur, c + half); if (b - a >= dur * 0.98) { a = 0; b = dur; } draw(); };
  const legend = el("div", { class: "legend", style: "margin-top:14px" });
  const vc = vizCard({ title: "Scan Activity", sub: "", extra: seg, onZoom: (d) => zoom(d > 0 ? 0.5 : 2), onReset: () => { a = 0; b = dur; off.clear(); draw(); }, onExpand: () => draw() });
  vc.card.appendChild(legend);
  if (!entries.length) { vc.body.appendChild(el("p", { class: "empty-state" }, "No scan activity recorded.")); vc.tools.node.hidden = seg.hidden = true; return vc.card; }
  const color = (c) => `var(${c})`, counts = new Map(KINDS.map(([k]) => [k, entries.filter((e) => e.Kind === k).length]));
  const drawLegend = () => legend.replaceChildren(...KINDS.filter(([k]) => counts.get(k)).map(([k, t, shape, c]) => el("button", { type: "button", class: "chip", "aria-pressed": String(!off.has(k)), title: `${off.has(k) ? "Show" : "Hide"} ${t}`, onClick: () => { off.has(k) ? off.delete(k) : off.add(k); draw(); } }, [legendMark(shape, color(c)), t, el("span", { class: "num c-3" }, num(counts.get(k)))])), el("span", { class: "c-3 t-subhead" }, "Select a kind to show or hide it. Drag across the chart to zoom."));
  const cum = footprintCumulative(entries);
  let svgEl = null, W = 1000, sx = null;
  function draw() {
    W = vc.body.clientWidth || W; drawLegend();
    const L = mode === "lanes" ? 108 : 40, T = 10, B = 30, rowH = 34, H = mode === "lanes" ? KINDS.length * rowH + T + B : (vc.isExpanded() ? 380 : 230);
    const X = (m) => L + ((m - a) / (b - a)) * (W - L - 14);
    const kids = [];
    for (let i = 0; i <= 5; i++) { const m = a + ((b - a) * i) / 5, x = X(m); kids.push(sv("line", { class: "grid-line", x1: x, x2: x, y1: T, y2: H - B }), sv("text", { x, y: H - 10, "text-anchor": "middle" }, `${m.toFixed(m < 10 ? 1 : 0)} min`)); }
    const vis = entries.filter((e) => e.elapsedMinutes >= a && e.elapsedMinutes <= b && !off.has(e.Kind));
    if (mode === "lanes") {
      KINDS.forEach(([k, t, , c], i) => kids.push(sv("text", { x: L - 12, y: T + i * rowH + rowH / 2 + 4, "text-anchor": "end", style: `fill:${off.has(k) ? "var(--label-4)" : "var(--label-2)"};font-size:12px` }, t), sv("line", { class: "grid-line", x1: L, x2: W - 14, y1: T + (i + 1) * rowH, y2: T + (i + 1) * rowH })));
      for (const e of vis) { const i = Math.max(0, KINDS.findIndex(([k]) => k === e.Kind)); kids.push(mark(KINDS[i][2], X(e.elapsedMinutes), T + i * rowH + rowH / 2, 5, color(KINDS[i][3]), { tabindex: "0", "data-e": String(entries.indexOf(e)), style: "cursor:pointer" })); }
      vc.setSub(`${fmtN(vis.length)} of ${fmtN(entries.length)} actions in view, ${a.toFixed(1)} to ${b.toFixed(1)} minutes into the scan.`);
    } else {
      const top = entries.length, Y = (v) => T + (H - B - T) * (1 - v / top);
      for (let i = 0; i <= 4; i++) { const v = Math.round((top * i) / 4); kids.push(sv("line", { class: "grid-line", x1: L, x2: W - 14, y1: Y(v), y2: Y(v) }), sv("text", { x: L - 8, y: Y(v) + 4, "text-anchor": "end" }, num(v))); }
      let d = `M${X(cum[0].x)} ${Y(0)}`; cum.forEach((p) => { d += `H${X(p.x)}V${Y(p.y)}`; }); d += `H${X(b)}`;
      kids.push(sv("path", { d, fill: "none", stroke: "var(--tint)", "stroke-width": 2, "stroke-linejoin": "round" }));
      vc.setSub(`${fmtN(entries.length)} actions logged over ${dur.toFixed(1)} minutes.`);
    }
    kids.push(sv("rect", { class: "sel-rect", y: T, height: H - B - T, width: 0, rx: 4 }));
    svgEl = sv("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "group", "aria-label": "Scan activity over time" }, kids);
    vc.body.replaceChildren(svgEl);
    vc.tools.zin.disabled = b - a < dur / 150; vc.tools.zout.disabled = vc.tools.reset.disabled = a === 0 && b === dur && !off.size;
    const at = (ev) => { const r = svgEl.getBoundingClientRect(); return a + ((((ev.clientX - r.left) / r.width) * W - L) / (W - L - 14)) * (b - a); };
    svgEl.addEventListener("pointerdown", (ev) => { sx = at(ev); svgEl.setPointerCapture(ev.pointerId); });
    svgEl.addEventListener("pointermove", (ev) => { if (sx == null) return; const s = svgEl.querySelector(".sel-rect"), x0 = X(Math.min(sx, at(ev))), x1 = X(Math.max(sx, at(ev))); s.setAttribute("x", x0); s.setAttribute("width", Math.max(0, x1 - x0)); tip.hide(); });
    svgEl.addEventListener("pointerup", (ev) => { if (sx == null) return; const e0 = Math.max(0, Math.min(sx, at(ev))), e1 = Math.min(dur, Math.max(sx, at(ev))); sx = null; if (e1 - e0 > dur / 300) { a = e0; b = e1; } draw(); });
  }
  tip.bind(vc.body, "[data-e]", (t) => { const e = entries[+t.dataset.e]; return e && { title: `${KINDS.find(([k]) => k === e.Kind)?.[1] ?? e.Kind}, ${e.elapsedMinutes.toFixed(1)} min in`, rows: [["Module", e.ModuleId ?? ""]], note: e.Detail }; });
  requestAnimationFrame(draw);
  onResize(vc.card, draw);
  return vc.card;
}
void icon;
