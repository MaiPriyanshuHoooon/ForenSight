// Activity calendar: one cell per day per year, intensity by number of recorded acts; a day opens its quarter-hour profile.
import { el, svg, seg, tipBind, tipLine } from "../ui.js";
import { opener, card } from "../kit.js";
import { fmtN } from "../../../modules/dom.js";
import { activityCalendar } from "../../shell/kit.js";

export const viable = (facts) => facts.filter((f) => f.Fields?.day_utc && f.Fields?.total_acts != null).length >= 5;

export function mount(host, app, ctx) {
  const open = opener(app);
  const accounts = [...new Set(ctx.facts.map((f) => f.Fields.account ?? "Unattributed"))];
  const st = { acct: "all", sel: null }, scanDay = String(app.meta?.ScanEndUtc ?? "").slice(0, 10);
  const days = () => { const m = new Map(); for (const f of ctx.facts) { const a = f.Fields.account ?? "Unattributed"; if (st.acct !== "all" && a !== st.acct) continue; const d = f.Fields.day_utc; const e = m.get(d) ?? { day: d, n: 0, q: new Array(96).fill(0), facts: [] }; e.n += Number(f.Fields.total_acts) || 0; String(f.Fields.quarter_hour_counts ?? "").split(",").forEach((v, i) => { if (i < 96) e.q[i] += Number(v) || 0; }); e.facts.push(f); m.set(d, e); } return m; };
  if (accounts.length > 1) host.appendChild(el("div", { class: "av-bar" }, [seg([{ key: "all", label: "Everyone" }, ...accounts.map((a) => ({ key: a, label: a }))], "all", (k) => { st.acct = k; st.sel = null; draw(); }, "Account").node]));
  const stage = el("div", {}), detail = el("div", {});
  host.append(stage, detail);
  function draw() {
    const m = days(), counts = new Map([...m].map(([d, e]) => [d, e.n]));
    const c = card({ title: "Daily Activity", sub: "Darker days have more recorded activity. Click a day for its quarter-hour profile (UTC)." });
    c.body.append(activityCalendar(counts, { end: [...counts.keys()].filter((d) => !scanDay || d <= scanDay).sort().pop(), selected: st.sel, label: "Activity by Day", tip: (d, n) => [["Recorded acts", n ? fmtN(n) : "none"]], onDay: (d) => { st.sel = d; drawDetail(days()); } }));
    stage.replaceChildren(c.card);
    drawDetail(m);
  }
  function drawDetail(m) {
    const e = st.sel && m.get(st.sel);
    if (!e) { detail.replaceChildren(); return; }
    const mx = Math.max(...e.q, 1), W = 960, bw = W / 96;
    const s = svg("svg", { class: "av-svg", viewBox: `0 0 ${W} 110`, style: "height:110px", role: "img", "aria-label": "Activity per Quarter Hour" });
    e.q.forEach((v, i) => { const h = v ? Math.max(3, (v / mx) * 72) : 0; const r = svg("rect", { x: i * bw + 1, y: 80 - h, width: bw - 2, height: h, rx: 2, style: "fill:var(--tint)" }); tipBind(r, () => [el("div", { class: "tt" }, `${String(Math.floor(i / 4)).padStart(2, "0")}:${String((i % 4) * 15).padStart(2, "0")} UTC`), tipLine("Acts", v)]); s.appendChild(r); if (i % 8 === 0) s.appendChild(svg("text", { x: i * bw, y: 100, class: "axt" }, `${String(i / 4).padStart(2, "0")}:00`)); });
    const c = card({ title: new Date(`${st.sel}T00:00:00Z`).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" }), sub: `${fmtN(e.n)} recorded acts across ${e.facts.length} ${e.facts.length === 1 ? "artefact" : "artefacts"}` });
    c.body.append(s, el("button", { type: "button", class: "vw-btn", style: "margin-top:12px", onClick: () => open(e.facts[0], e.facts, { title: st.sel }) }, "Open Details"));
    detail.replaceChildren(el("div", { style: "height:16px" }), c.card);
  }
  draw();
  return { destroy() {} };
}
