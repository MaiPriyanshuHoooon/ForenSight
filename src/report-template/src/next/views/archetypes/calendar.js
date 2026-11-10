// Activity calendar: one cell per day per year, intensity by number of recorded acts; a day opens its quarter-hour profile.
import { el, svg, seg, tipBind, tipLine } from "../ui.js";
import { opener, card } from "../kit.js";
import { fmtN } from "../../../modules/dom.js";

const CELL = 13, GAP = 3, MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const viable = (facts) => facts.filter((f) => f.Fields?.day_utc && f.Fields?.total_acts != null).length >= 5;
const dayMs = (d) => Date.parse(`${d}T00:00:00Z`);

export function mount(host, app, ctx) {
  const open = opener(app);
  const accounts = [...new Set(ctx.facts.map((f) => f.Fields.account ?? "Unattributed"))];
  const st = { acct: "all", sel: null };
  const days = () => { const m = new Map(); for (const f of ctx.facts) { const a = f.Fields.account ?? "Unattributed"; if (st.acct !== "all" && a !== st.acct) continue; const d = f.Fields.day_utc; const e = m.get(d) ?? { day: d, n: 0, q: new Array(96).fill(0), facts: [] }; e.n += Number(f.Fields.total_acts) || 0; String(f.Fields.quarter_hour_counts ?? "").split(",").forEach((v, i) => { if (i < 96) e.q[i] += Number(v) || 0; }); e.facts.push(f); m.set(d, e); } return m; };
  if (accounts.length > 1) host.appendChild(el("div", { class: "av-bar" }, [seg([{ key: "all", label: "Everyone" }, ...accounts.map((a) => ({ key: a, label: a }))], "all", (k) => { st.acct = k; st.sel = null; draw(); }, "Account").node]));
  const stage = el("div", {}), detail = el("div", {});
  host.append(stage, detail);
  function draw() {
    const m = days(), vals = [...m.values()].map((e) => e.n).sort((a, b) => a - b);
    const q = (p) => vals[Math.min(vals.length - 1, Math.floor(vals.length * p))] ?? 1;
    const cuts = [q(.25), q(.5), q(.75), q(.92)];
    const level = (n) => (n <= 0 ? 0 : cuts.findIndex((c) => n <= c) + 1 || 5);
    const years = [...new Set([...m.keys()].map((d) => d.slice(0, 4)))].sort().reverse();
    const out = years.map((y) => {
      const jan1 = new Date(Date.UTC(+y, 0, 1)), off = (jan1.getUTCDay() + 6) % 7, weeks = 54, W = 30 + weeks * (CELL + GAP);
      const s = svg("svg", { class: "av-svg", viewBox: `0 0 ${W} ${22 + 7 * (CELL + GAP)}`, style: `height:${22 + 7 * (CELL + GAP)}px;min-width:${W}px`, role: "img", "aria-label": `Activity in ${y}` });
      for (let mo = 0; mo < 12; mo++) { const wk = Math.floor((Date.UTC(+y, mo, 1) - jan1.getTime()) / 864e5 + off) / 7; s.appendChild(svg("text", { x: 30 + Math.floor(wk) * (CELL + GAP), y: 10, class: "axt" }, MON[mo])); }
      ["Mon", "Wed", "Fri"].forEach((d, i) => s.appendChild(svg("text", { x: 0, y: 22 + (i * 2) * (CELL + GAP) + 10, class: "axt" }, d)));
      for (let i = 0; i < 366; i++) {
        const t = jan1.getTime() + i * 864e5, dt = new Date(t); if (dt.getUTCFullYear() !== +y) break;
        const key = dt.toISOString().slice(0, 10), e = m.get(key), lv = e ? level(e.n) : 0, wk = Math.floor((i + off) / 7), dow = (i + off) % 7;
        const r = svg("rect", { x: 30 + wk * (CELL + GAP), y: 18 + dow * (CELL + GAP), width: CELL, height: CELL, rx: 3, tabindex: e ? "0" : "-1", style: `fill:${lv ? `color-mix(in srgb, var(--tint) ${[20, 38, 56, 78, 100][lv - 1]}%, transparent)` : "var(--fill-1)"};${e ? "cursor:pointer" : ""}${st.sel === key ? ";stroke:var(--label-1);stroke-width:1.6" : ""}` });
        if (e) { r.addEventListener("click", () => { st.sel = key; draw(); }); r.addEventListener("keydown", (ev) => ev.key === "Enter" && (st.sel = key, draw())); }
        tipBind(r, () => [el("div", { class: "tt" }, dt.toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" })), tipLine("Recorded acts", e ? fmtN(e.n) : "none")]);
        s.appendChild(r);
      }
      return el("div", { style: "margin-bottom:10px" }, [el("div", { class: "av-title", style: "margin-bottom:6px" }, [y, el("span", { class: "av-meta", style: "margin-left:10px;font-weight:400" }, `${fmtN([...m.values()].filter((e) => e.day.startsWith(y)).length)} active days`)]), el("div", { style: "overflow-x:auto" }, s)]);
    });
    const c = card({ title: "Days with recorded activity", sub: "Darker means more recorded acts that day. Click a day for its quarter-hour profile (UTC)." });
    c.body.append(...out, el("div", { class: "av-legend" }, [el("span", {}, "Less"), ...[20, 38, 56, 78, 100].map((p) => el("span", {}, el("i", { style: `background:color-mix(in srgb, var(--tint) ${p}%, transparent)` }))), el("span", {}, "More")]));
    stage.replaceChildren(c.card);
    drawDetail(m);
  }
  function drawDetail(m) {
    const e = st.sel && m.get(st.sel);
    if (!e) { detail.replaceChildren(); return; }
    const mx = Math.max(...e.q, 1), W = 960, bw = W / 96;
    const s = svg("svg", { class: "av-svg", viewBox: `0 0 ${W} 110`, style: "height:110px", role: "img", "aria-label": "Acts per quarter hour" });
    e.q.forEach((v, i) => { const h = v ? Math.max(3, (v / mx) * 72) : 0; const r = svg("rect", { x: i * bw + 1, y: 80 - h, width: bw - 2, height: h, rx: 2, style: "fill:var(--tint)" }); tipBind(r, () => [el("div", { class: "tt" }, `${String(Math.floor(i / 4)).padStart(2, "0")}:${String((i % 4) * 15).padStart(2, "0")} UTC`), tipLine("Acts", v)]); s.appendChild(r); if (i % 8 === 0) s.appendChild(svg("text", { x: i * bw, y: 100, class: "axt" }, `${String(i / 4).padStart(2, "0")}:00`)); });
    const c = card({ title: new Date(`${st.sel}T00:00:00Z`).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" }), sub: `${fmtN(e.n)} recorded acts across ${e.facts.length} record(s)` });
    c.body.append(s, el("button", { type: "button", class: "vw-btn", style: "margin-top:12px", onClick: () => open(e.facts[0], e.facts, { title: st.sel }) }, "Open the record"));
    detail.replaceChildren(el("div", { style: "height:16px" }), c.card);
  }
  draw();
  return { destroy() {} };
}
