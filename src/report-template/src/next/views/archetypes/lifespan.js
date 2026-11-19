// Lifespans: one lane per app, one bar per session on a shared, zoomable time axis, with a history overview above.
import { el, svg, icon, seg, chip, tipBind, tipLine } from "../ui.js";
import { opener, card, toolsFor, basename } from "../kit.js";
import { fmtInstant, displayParts, fmtN } from "../../../modules/dom.js";

const W = 1000, LANE = 26, LBL = 170, DAY = 864e5;
export const viable = (facts) => facts.filter((f) => Date.parse(f.Fields?.start_utc) && Date.parse(f.Fields?.end_utc)).length >= 5;
const dur = (s) => { s = Number(s); return s >= 3600 ? `${(s / 3600).toFixed(1)} h` : s >= 60 ? `${Math.round(s / 60)} min` : `${s} s`; };

export function mount(host, app, ctx) {
  const open = opener(app);
  const rows = ctx.facts.map((f) => ({ f, a: Date.parse(f.Fields.start_utc), b: Date.parse(f.Fields.end_utc), lane: f.Fields.app || f.Fields.application || basename(f.Fields.bundle_id || f.Fields.package) || "Unknown", sus: f.Fields.interaction === "sustained" })).filter((r) => Number.isFinite(r.a) && Number.isFinite(r.b));
  const lanes = new Map(); for (const r of rows) { const l = lanes.get(r.lane) ?? { name: r.lane, rows: [], total: 0 }; l.rows.push(r); l.total += r.b - r.a; lanes.set(r.lane, l); }
  const laneList = [...lanes.values()].sort((a, b) => b.total - a.total);
  const min = Math.min(...rows.map((r) => r.a)), max = Math.max(...rows.map((r) => r.b));
  const st = { t0: Math.max(min, max - 14 * DAY), t1: max + DAY / 2, sus: false, hide: new Set(), q: "" };
  const def = () => { st.t0 = Math.max(min, max - 14 * DAY); st.t1 = max + DAY / 2; draw(); };

  const tabs = seg([{ key: "14", label: "Last 14 days" }, { key: "90", label: "3 months" }, { key: "all", label: "All time" }], "14", (k) => { st.t1 = max + DAY / 2; st.t0 = k === "all" ? min - DAY : Math.max(min - DAY, max - Number(k) * DAY); draw(); }, "Range");
  const topN = laneList.slice(0, 8);
  const bar = el("div", { class: "av-bar" }, [tabs.node, chip("Sustained use only", false, (on) => { st.sus = on; draw(); }, rows.filter((r) => r.sus).length), ...topN.map((l) => chip(l.name, true, (on) => { on ? st.hide.delete(l.name) : st.hide.add(l.name); draw(); })), el("span", { class: "grow" })]);
  host.appendChild(bar);

  // overview: sessions per month, click to jump
  const months = new Map(); for (const r of rows) { const d = new Date(r.a); const k = `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, "0")}`; months.set(k, (months.get(k) ?? 0) + 1); }
  const mkeys = [...months.keys()].sort(), mmax = Math.max(...months.values());
  const ov = svg("svg", { class: "av-svg", viewBox: `0 0 ${W} 70`, role: "img", "aria-label": "Sessions per month, click a bar to jump there", style: "height:70px" });
  const ovc = card({ title: "Usage over time", sub: "Sessions per month. Click a month to jump to it." });
  const bw = Math.max(2, (W - LBL) / Math.max(1, mkeys.length));
  mkeys.forEach((k, i) => {
    const h = Math.max(2, (months.get(k) / mmax) * 46), x = LBL + i * bw;
    const r = svg("rect", { x, y: 56 - h, width: Math.max(1, bw - 1.5), height: h, rx: 1.5, style: "fill:var(--data);cursor:pointer", tabindex: "0" });
    const go = () => { const t = Date.parse(`${k}-01T00:00:00Z`); st.t0 = t; st.t1 = t + 31 * DAY; draw(); };
    r.addEventListener("click", go); r.addEventListener("keydown", (e) => e.key === "Enter" && go());
    tipBind(r, () => [el("div", { class: "tt" }, k), tipLine("Sessions", fmtN(months.get(k)))]);
    ov.appendChild(r);
    if (i % Math.ceil(mkeys.length / 12) === 0) ov.appendChild(svg("text", { x, y: 68, class: "axt" }, k));
  });
  ovc.body.appendChild(ov); host.appendChild(ovc.card);
  ovc.card.style.marginBottom = "16px";

  const sv = svg("svg", { class: "av-svg", role: "img", "aria-label": "App session lifespans", style: "cursor:grab" });
  const c = card({ title: "When each app was in use", sub: "One bar per session. Dark bars are sustained use, light bars are brief. Scroll to zoom, drag to pan." });
  const zoom = (f, cx = .5) => { const span = st.t1 - st.t0, nspan = Math.min(Math.max(span / f, 20 * 60e3), (max - min) * 1.2 + DAY); const c0 = st.t0 + span * cx; st.t0 = c0 - nspan * cx; st.t1 = st.t0 + nspan; draw(); };
  c.card.querySelector(".vw-card-h").appendChild(toolsFor(c.card, { zoomIn: () => zoom(1.6), zoomOut: () => zoom(1 / 1.6), reset: def }));
  c.body.appendChild(sv); host.appendChild(c.card);
  sv.addEventListener("wheel", (e) => { e.preventDefault(); const b = sv.getBoundingClientRect(); const cx = Math.min(1, Math.max(0, ((e.clientX - b.left) * (W / b.width) - LBL) / (W - LBL))); zoom(Math.exp(-e.deltaY * 0.002), cx); }, { passive: false });
  let drag = null;
  sv.addEventListener("pointerdown", (e) => { if (e.target.closest("[data-node]")) return; drag = { x: e.clientX, t0: st.t0, t1: st.t1 }; sv.setPointerCapture(e.pointerId); sv.style.cursor = "grabbing"; });
  sv.addEventListener("pointermove", (e) => { if (!drag) return; const b = sv.getBoundingClientRect(), dt = ((e.clientX - drag.x) * (W / b.width) / (W - LBL)) * (drag.t1 - drag.t0); st.t0 = drag.t0 - dt; st.t1 = drag.t1 - dt; draw(); });
  sv.addEventListener("pointerup", () => { drag = null; sv.style.cursor = "grab"; });

  const tickStep = (span) => [[60e3, 1], [5 * 60e3, 1], [3600e3, 1], [6 * 3600e3, 1], [DAY, 1], [7 * DAY, 1], [30 * DAY, 1], [365 * DAY, 1]].find(([s]) => span / s <= 9)?.[0] ?? 365 * DAY;
  function fmtTick(t, step) { const p = displayParts(t); return step >= 30 * DAY ? p.day.slice(0, 7) : step >= DAY ? p.day.slice(5) : `${String(p.hour).padStart(2, "0")}:${String(p.minute).padStart(2, "0")}`; }
  let raf = 0;
  function draw() { cancelAnimationFrame(raf); raf = requestAnimationFrame(render); }
  function render() {
    const shown = laneList.filter((l) => !st.hide.has(l.name)).slice(0, 30);
    const H = 34 + shown.length * LANE + 8;
    sv.setAttribute("viewBox", `0 0 ${W} ${H}`); sv.style.height = `${Math.min(H, 760)}px`;
    const x = (t) => LBL + ((t - st.t0) / (st.t1 - st.t0)) * (W - LBL);
    const kids = [];
    const step = tickStep(st.t1 - st.t0);
    for (let t = Math.ceil(st.t0 / step) * step; t < st.t1; t += step) { kids.push(svg("line", { class: "ax", x1: x(t), x2: x(t), y1: 22, y2: H })); kids.push(svg("text", { class: "axt", x: x(t) + 3, y: 14 }, fmtTick(t, step))); }
    let drawn = 0;
    shown.forEach((l, i) => {
      const y = 34 + i * LANE;
      kids.push(svg("text", { x: 4, y: y + 16, style: "font-size:12px" }, l.name.length > 24 ? l.name.slice(0, 23) + "…" : l.name));
      kids.push(svg("line", { class: "ax", x1: LBL, x2: W, y1: y + LANE - 1, y2: y + LANE - 1 }));
      for (const r of l.rows) {
        if (r.b < st.t0 || r.a > st.t1 || (st.sus && !r.sus)) continue;
        const x0 = x(r.a), w = Math.max(2, x(r.b) - x0); drawn++;
        const rect = svg("rect", { x: Math.max(LBL, x0), y: y + 4, width: Math.max(1.5, Math.min(w, W - x0)), height: LANE - 9, rx: 3, style: `fill:${r.sus ? "var(--tint)" : "var(--data)"};fill-opacity:${r.sus ? .9 : .6};cursor:pointer`, "data-node": "", tabindex: "-1" });
        rect.addEventListener("click", () => open(r.f, l.rows.map((z) => z.f).sort((p, q) => p.Fields.start_utc < q.Fields.start_utc ? 1 : -1), { title: l.name, subtitle: `${dur(r.f.Fields.duration_seconds)} session` }));
        tipBind(rect, () => [el("div", { class: "tt" }, l.name), tipLine("Started", fmtInstant(r.f.Fields.start_utc)), tipLine("Ended", fmtInstant(r.f.Fields.end_utc)), tipLine("Length", dur(r.f.Fields.duration_seconds)), tipLine("Use", r.f.Fields.interaction)]);
        kids.push(rect);
      }
    });
    if (!drawn) kids.push(svg("text", { x: LBL + 20, y: 70 }, "No sessions in this window. Zoom out or pick another month."));
    sv.replaceChildren(...kids);
    note.textContent = `${fmtN(drawn)} sessions in view, ${shown.length} apps`;
  }
  const note = el("span", { class: "vw-status" }, ""); bar.appendChild(note);
  render();
  return { destroy() { cancelAnimationFrame(raf); } };
}
