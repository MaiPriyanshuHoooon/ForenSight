// Correlation time views: storyline (finding lanes + brush), activity calendar, hour heatmap. Each is a zoomable viz card.
import { el, clear, S, SEV, vizCard, svgZoom, tipShow, tipHide, fmt } from "./evkit.js";
import { DAY, WD, toLocal, hourOf, dayLabel, dayLabelY, weekdayOf, monthOf, dayIndex, clip, maxOf, dayAtX, onAccount } from "../../modules/correlation-ui.js";
import { activityBins, hoursByDay, silentStretches, SILENT_WORDING, MIN_EVENTS } from "../../modules/correlation-activity.js";
import { stepRows } from "../../modules/correlation-flow.js";
import { displayZoneName, isZoneTimeDisplay } from "../../modules/dom.js";

const heat = (s) => `color-mix(in srgb, var(--tint) ${Math.round(Math.max(0, Math.min(1, s)) * 100)}%, transparent)`;
const tipRows = (rows) => rows;
const zone = () => (isZoneTimeDisplay() ? displayZoneName() : "UTC");

/** Shared card plumbing: draw(W) builds the svg (with data-w/h); the card zooms, pans and redraws on expand. */
function timeCard(o, cx) {
  let z = null;
  const card = vizCard({ title: o.title, sub: o.sub, bodyCls: `panable${o.limit ? " limit" : ""}`, onZoom: (f) => z?.zoom(f), onReset: () => z?.reset(), onExpand: () => card.draw() });
  card.draw = () => {
    clear(card.body);
    const W = Math.max(520, (card.body.clientWidth || 940) - 8);
    const svg = o.draw(W, card);
    if (!svg) return;
    svg.dataset.w = svg.getAttribute("width"); svg.dataset.h = svg.getAttribute("height");
    svg.setAttribute("viewBox", `0 0 ${svg.dataset.w} ${svg.dataset.h}`);
    card.body.appendChild(svg);
    z = svgZoom(card.body, svg);
  };
  return card;
}

export function storyCard(cx) {
  return timeCard({
    title: "Storyline", limit: true, sub: "Each finding on its own line, steps in time order. Click a line to select it; drag across the timeline to set the page's dates.",
    draw(W) {
      const { state, findings, model, acq } = cx;
      const L = 220, R = W - 16, LH = 44, top = 56, T0 = state.r0 * DAY, T1 = (state.r1 + 1) * DAY;
      const tx = (t) => L + ((t - T0) / (T1 - T0)) * (R - L);
      const acqLt = Number.isNaN(acq) ? null : toLocal(acq);
      const at = (s) => tx(s.lt ?? acqLt ?? T1);
      const lanes = findings.map((f, i) => [f, i]).filter(([f]) => cx.visible(f));
      const H = top + Math.max(1, lanes.length) * LH + 34;
      const svg = S("svg", { width: W, height: H, role: "img", "aria-label": "Storyline of findings over time" });
      const NB = 48, bins = activityBins(model, state.acct, T0, T1, NB), bmax = maxOf(bins, 1), bh = (T1 - T0) / NB / 36e5;
      svg.append(S("text", { x: 0, y: 16, fill: "var(--label-2)", "font-size": 12 }, "Machine activity"), S("text", { x: 0, y: 31, fill: "var(--label-3)", "font-size": 10.5 }, `dated acts per ${bh < 24 ? `${Math.max(1, Math.round(bh))} h` : `${Math.round(bh / 24)} days`}`));
      const yB = top + Math.max(1, lanes.length) * LH - 8, nd = state.r1 - state.r0 + 1, every = Math.max(1, Math.ceil(nd / 8));
      // brush layer first so lanes and dots sit above it
      const brushHit = S("rect", { x: L, y: 40, width: R - L, height: Math.max(0, yB - 40), fill: "transparent" });
      svg.appendChild(brushHit);
      bins.forEach((n, i) => {
        if (!n) return;
        const h = 3 + (n / bmax) * 30, x = L + (i * (R - L)) / NB;
        const b = S("rect", { x, y: 40 - h, width: Math.max(1, (R - L) / NB - 2), height: h, rx: 2, fill: "var(--data)", "fill-opacity": 0.6 });
        b.addEventListener("pointermove", (e) => tipShow(e, `${fmt(n)} act(s)`, [["From", `${dayLabel(Math.floor((T0 + (i * (T1 - T0)) / NB) / DAY))} ${String(new Date(T0 + (i * (T1 - T0)) / NB).getUTCHours()).padStart(2, "0")}:00`], ["What", "every dated act the engine counted, not only findings"]]));
        b.addEventListener("pointerleave", tipHide);
        svg.appendChild(b);
      });
      for (let d = state.r0; d <= state.r1; d += every) {
        const x = tx(d * DAY);
        svg.append(S("line", { x1: x, x2: x, y1: 44, y2: yB, stroke: "var(--hairline)" }), S("text", { x, y: yB + 16, fill: "var(--label-3)", "font-size": 11, "text-anchor": "middle" }, dayLabel(d)));
      }
      if (acqLt != null && acqLt >= T0 && acqLt < T1) {
        const xa = tx(acqLt);
        svg.append(S("line", { x1: xa, x2: xa, y1: 44, y2: yB, stroke: "var(--tint)", "stroke-opacity": 0.6, "stroke-dasharray": "3 3" }), S("text", { x: xa - 3, y: yB + 29, fill: "var(--tint)", "font-size": 10, "text-anchor": "end" }, "acquired (undated steps drawn here)"));
      }
      if (!lanes.length) svg.appendChild(S("text", { x: L, y: top + 20, fill: "var(--label-3)", "font-size": 13 }, "No finding steps in the selected filters."));
      lanes.forEach(([f, li], row) => {
        const y = top + row * LH + LH / 2 - 8, on = f.id === state.sel, col = SEV[f.tier];
        const vis = f.steps.map((s, k) => [s, k]).filter(([s]) => cx.stepOn(s)).sort((a, b) => at(a[0]) - at(b[0]));
        const g = S("g", { "data-hit": "" });
        g.addEventListener("click", () => cx.select(f.id));
        g.append(S("rect", { x: 0, y: y - LH / 2 + 2, width: W, height: LH - 4, rx: 10, fill: on ? "var(--tint)" : "transparent", "fill-opacity": on ? 0.1 : 0, style: "cursor:pointer" }), S("line", { x1: L, x2: R, y1: y, y2: y, stroke: "var(--hairline)" }),
          S("text", { x: 10, y: y + 4, fill: on ? "var(--label-1)" : "var(--label-2)", "font-size": 12.5, "font-weight": on ? 600 : 400, style: "cursor:pointer" }, clip(f.title, 34)));
        const xs = vis.map(([s]) => Math.max(L, Math.min(R, at(s))));
        const gg = S("g", { opacity: on ? 1 : 0.6 });
        if (xs.length > 1) gg.appendChild(S("line", { x1: Math.min(...xs), x2: Math.max(...xs), y1: y, y2: y, stroke: on ? "var(--tint)" : col, "stroke-width": 2 }));
        xs.forEach((x, j) => {
          const [s, k] = vis[j];
          gg.appendChild(S("circle", { cx: x, cy: y, r: on ? 9 : 6, fill: "var(--canvas)", stroke: col, "stroke-width": 2, "stroke-dasharray": s.lt == null ? "2 2" : null }));
          if (cx.isQuiet(s)) gg.appendChild(S("circle", { cx: x, cy: y, r: on ? 13 : 9, fill: "none", stroke: SEV.medium, "stroke-width": 1.2, "stroke-dasharray": "2 2" }));
          if (on) gg.appendChild(S("text", { x, y: y + 3.5, fill: "var(--label-1)", "font-size": 9.5, "text-anchor": "middle", "pointer-events": "none" }, k + 1));
          const dot = S("circle", { cx: x, cy: y, r: 11, fill: "transparent", style: "cursor:pointer", "data-dot": "" });
          dot.addEventListener("pointermove", (e) => tipShow(e, `${k + 1}. ${s.step}`, stepRows(f, s, cx.isQuiet(s)), col));
          dot.addEventListener("pointerleave", tipHide);
          dot.addEventListener("click", (e) => { e.stopPropagation(); cx.select(f.id); cx.openStep(f, s); });
          gg.appendChild(dot);
        });
        g.appendChild(gg);
        svg.appendChild(g);
      });
      // brush: drag across the axis to set the page's dates
      const brush = S("rect", { x: 0, y: 44, width: 0, height: Math.max(0, yB - 44), fill: "var(--tint)", "fill-opacity": 0.14, stroke: "var(--tint)", "stroke-opacity": 0.5, "pointer-events": "none" });
      svg.appendChild(brush);
      const scale = () => W / (svg.getBoundingClientRect().width || W);
      const xt = (e) => Math.max(L, Math.min(R, (e.clientX - svg.getBoundingClientRect().left) * scale()));
      let bx = null;
      svg.addEventListener("pointerdown", (e) => { if (e.target.closest("[data-dot]")) return; const x = (e.clientX - svg.getBoundingClientRect().left) * scale(); if (x >= L) { bx = xt(e); svg.setPointerCapture?.(e.pointerId); } });
      svg.addEventListener("pointermove", (e) => { if (bx == null) return; const x = xt(e); brush.setAttribute("x", Math.min(bx, x)); brush.setAttribute("width", Math.abs(x - bx)); });
      svg.addEventListener("pointerup", (e) => {
        if (bx == null) return;
        const x = xt(e), a = bx; bx = null;
        if (Math.abs(x - a) > 8) cx.setRange(dayAtX(Math.min(a, x), L, R, state.r0, state.r1), dayAtX(Math.max(a, x), L, R, state.r0, state.r1));
        else brush.setAttribute("width", 0);
      });
      return svg;
    },
  }, cx);
}

export function calendarCard(cx) {
  return timeCard({
    title: "Activity calendar", sub: "How the machine was used, one square a day. Click a day to filter the page to it; shift-click to extend.",
    draw(W) {
      const { state, model, findings } = cx;
      if (model.buckets.length === 0) { return null; }
      const byDay = hoursByDay(model, state.acct), dayTotal = new Map([...byDay].map(([d, r]) => [d, r.reduce((a, b) => a + b, 0)]));
      const silent = silentStretches(dayTotal, model.minDay, model.maxDay), silentAt = (d) => silent.find(([a, b]) => d >= a && d <= b);
      const stepsOn = new Map();
      findings.forEach((f) => f.steps.forEach((s) => { if (s.lt == null || !onAccount(s.account, state.acct)) return; const d = dayIndex(s.lt); if (!stepsOn.has(d)) stepsOn.set(d, []); stepsOn.get(d).push({ f, s }); }));
      const topTier = (l) => l.reduce((t, x) => ({ low: 0, medium: 1, high: 2, critical: 3 }[x.f.tier] > ({ low: 0, medium: 1, high: 2, critical: 3 }[t]) ? x.f.tier : t), "low");
      const calEnd = Math.min(model.maxDay, state.calEnd ?? model.maxDay), calStart = calEnd - 370, off = weekdayOf(calStart), cols = Math.ceil((371 + off) / 7);
      const cs = Math.max(6, Math.min(15, (W - 34) / cols - 3)), step = cs + 3;
      const svg = S("svg", { width: W, height: 7 * step + 36, role: "img", "aria-label": "Calendar of daily activity" });
      [1, 3, 5].forEach((r) => svg.appendChild(S("text", { x: 0, y: 18 + r * step + cs - 2, fill: "var(--label-3)", "font-size": 10 }, WD[r])));
      let maxd = 1;
      for (let d = calStart; d <= calEnd; d++) maxd = Math.max(maxd, dayTotal.get(d) ?? 0);
      for (let d = calStart; d <= calEnd; d++) {
        const i = d - calStart, c = Math.floor((i + off) / 7), r = (i + off) % 7, x = 34 + c * step, y = 16 + r * step;
        if (new Date(d * DAY).getUTCDate() === 1) svg.appendChild(S("text", { x, y: 10, fill: "var(--label-3)", "font-size": 10 }, monthOf(d)));
        const n = dayTotal.get(d) ?? 0, st = stepsOn.get(d) ?? [], sil = silentAt(d), inR = d >= state.r0 && d <= state.r1;
        const ring = st.length ? SEV[topTier(st)] : sil ? SEV.medium : null;
        const sq = S("rect", { x, y, width: cs, height: cs, rx: 2.5, fill: n ? heat(0.14 + 0.76 * n / maxd) : "var(--fill-2)", stroke: ring ?? "none", "stroke-width": 1.6, "stroke-dasharray": st.length ? null : "3 2", opacity: inR ? 1 : 0.3, style: "cursor:pointer", "data-hit": "" });
        sq.addEventListener("click", (e) => { if (e.shiftKey && state.anchor != null) cx.setRange(state.anchor, d); else { state.anchor = d; cx.setRange(d, d); } });
        sq.addEventListener("pointermove", (e) => tipShow(e, `${WD[weekdayOf(d)]} ${dayLabelY(d)}`, [["Activity", n ? `${fmt(n)} act(s)` : "no records"], ...(sil ? [["Silent", `${sil[1] - sil[0] + 1} days with no records. ${SILENT_WORDING}.`]] : []), ...st.slice(0, 6).map(({ f, s }) => [f.shortName, s.step])], ring));
        sq.addEventListener("pointerleave", tipHide);
        svg.appendChild(sq);
      }
      const nav = [];
      svg.appendChild(S("text", { x: 34, y: 7 * step + 30, fill: "var(--label-3)", "font-size": 10.5 }, `${dayLabelY(calStart)} – ${dayLabelY(calEnd)} · darker: busier · dashed amber ring: silent stretch · solid ring: a finding step that day · faded: outside the range`));
      return svg;
    },
  }, cx);
}

export function heatmapCard(cx) {
  const card = timeCard({
    title: "Hours of the day", sub: "When in the day the machine was active, in the report's time zone. A dot is a finding step; amber outline is activity in an hour this machine is normally quiet.",
    draw(W) {
      const { state, model, findings } = cx, quiet = model.quiet;
      if (model.buckets.length === 0) return null;
      const byDay = hoursByDay(model, state.acct);
      const stepsOn = new Map();
      findings.forEach((f) => f.steps.forEach((s) => { if (s.lt == null || !onAccount(s.account, state.acct)) return; const d = dayIndex(s.lt); if (!stepsOn.has(d)) stepsOn.set(d, []); stepsOn.get(d).push({ f, s }); }));
      const span = state.r1 - state.r0 + 1, perDay = span <= 14, rows = [];
      if (perDay) for (let d = state.r0; d <= state.r1; d++) rows.push({ label: `${WD[weekdayOf(d)]} ${dayLabel(d)}`, days: [d] });
      else for (let k = 1; k <= 7; k++) { const dw = k % 7, days = []; for (let d = state.r0; d <= state.r1; d++) if (weekdayOf(d) === dw) days.push(d); rows.push({ label: WD[dw], days }); }
      const L = 78, cw = (W - L) / 24, ch = 24;
      const svg = S("svg", { width: W, height: rows.length * ch + 24, role: "img", "aria-label": "Activity by hour of day" });
      const vals = rows.map((r) => Array.from({ length: 24 }, (_, h) => r.days.reduce((s, d) => s + (byDay.get(d)?.[h] ?? 0), 0) / Math.max(1, r.days.length)));
      let vmax = 1; vals.forEach((r) => r.forEach((v) => { vmax = Math.max(vmax, v); }));
      rows.forEach((row, ri) => {
        const y = ri * ch;
        svg.appendChild(S("text", { x: 0, y: y + ch / 2 + 4, fill: "var(--label-2)", "font-size": 11 }, row.label));
        for (let h = 0; h < 24; h++) {
          const v = vals[ri][h], x = L + h * cw;
          const odd = quiet && quiet[h] ? row.days.filter((d) => (byDay.get(d)?.[h] ?? 0) > 0) : [];
          const here = row.days.flatMap((d) => stepsOn.get(d) ?? []).filter(({ s }) => hourOf(s.lt) === h);
          const mine = here.some((t) => t.f.id === state.sel);
          const c = S("rect", { x: x + 1, y: y + 1, width: cw - 2, height: ch - 2, rx: 3, fill: v ? heat(0.1 + 0.85 * v / vmax) : "var(--fill-2)", stroke: mine ? "var(--tint)" : odd.length ? SEV.medium : "none", "stroke-width": 1.6, "stroke-dasharray": mine ? null : "3 2", "data-hit": "" });
          c.addEventListener("pointermove", (e) => tipShow(e, `${row.label} · ${String(h).padStart(2, "0")}:00–${String(h + 1).padStart(2, "0")}:00`, [["Activity", `${Math.round(v * 10) / 10} act(s)${perDay ? "" : " (average)"}`], ...(odd.length ? [["Unusual", "activity in a quiet hour for this machine"]] : []), ...here.slice(0, 6).map(({ f, s }) => [f.shortName, s.step])], here[0] ? SEV[here[0].f.tier] : odd.length ? SEV.medium : null));
          c.addEventListener("pointerleave", tipHide);
          if (here.length) { c.style.cursor = "pointer"; c.addEventListener("click", () => cx.select(here[0].f.id)); }
          svg.appendChild(c);
          here.slice(0, 4).forEach(({ f }, i) => svg.appendChild(S("circle", { cx: x + cw / 2 + (i - (Math.min(here.length, 4) - 1) / 2) * 7, cy: y + ch / 2, r: 3.2, fill: SEV[f.tier], "pointer-events": "none" })));
        }
      });
      [0, 3, 6, 9, 12, 15, 18, 21].forEach((h) => svg.appendChild(S("text", { x: L + h * cw + 2, y: rows.length * ch + 16, fill: "var(--label-3)", "font-size": 10 }, `${String(h).padStart(2, "0")}:00`)));
      return svg;
    },
  }, cx);
  return card;
}

/** One line on quiet hours for the filter strip. */
export function quietLine(cx) {
  const q = cx.model.quiet;
  if (!q) return `Quiet hours: not assessed (fewer than ${MIN_EVENTS} dated acts)`;
  const hrs = q.map((v, h) => (v ? h : -1)).filter((h) => h >= 0), runs = [];
  for (const h of hrs) { const l = runs.at(-1); if (l && l[1] === h - 1) l[1] = h; else runs.push([h, h]); }
  const p = (n) => String(n).padStart(2, "0");
  return `Quiet hours (${zone()}): ${runs.map(([a, b]) => (a === b ? `${p(a)}:00` : `${p(a)}:00–${p(b + 1)}:00`)).join(", ") || "none"}`;
}
