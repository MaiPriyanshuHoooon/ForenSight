// Device: the phone card, spyware indicator check, device record and accounts, plus Calls, Call network and Money views.
// People show as the saved contact name; only numbers not in the address book show raw. Counts stay plain.
import ForceGraph from "force-graph";
import { ct, lbl, el, clear, S, ico, seg, chip, btn, svgCard, vizCard, tipShow, tipHide, cssv, rgbVar, SERIES, fmt, emptyState, sevPill, SEV, TIER_LABEL, TIER_RANK } from "./evkit.js";
import { severityTier } from "../../modules/theme.js";
import { parseVerdict } from "../../modules/verdict-hero.js";
import "./dossier.css";
import { phoneDataset, relocalize } from "../../modules/phone-data.js";
import { indicatorCheck } from "../../modules/phone.js";
import { toLocal } from "../../modules/correlation-ui.js";
import { fmtInstant } from "../../modules/dom.js";
import { calm } from "./graph-calm.js";
import { FONT_STACK } from "../../modules/font.js";

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], WDN = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"], pad = (n) => String(n).padStart(2, "0");
const DAYS = 86400, sum = (a) => a.reduce((s, x) => s + x, 0), clip = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
const dur = (s) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${pad(Math.floor((s % 3600) / 60))}m` : s >= 60 ? `${Math.floor(s / 60)}m ${pad(s % 60)}s` : `${s}s`);
const inr = (n) => `₹${Math.round(Math.abs(n)).toLocaleString("en-IN")}`, inrS = (n) => (n < 0 ? "−" : "") + inr(n);
const cmp = (n) => { const a = Math.abs(n); return `₹${a >= 1e5 ? `${(a / 1e5).toFixed(a >= 1e6 ? 0 : 1)}L` : a >= 1e3 ? `${Math.round(a / 1e3)}k` : Math.round(a)}`; };
const ymd = (dn) => new Date(dn * DAYS * 1000).toISOString().slice(0, 10), dayOf = (s) => Math.round(Date.UTC(+s.slice(0, 4), +s.slice(5, 7) - 1, +s.slice(8, 10)) / DAYS / 1000);
const fD = (t) => ymd(Math.floor(toLocal(t * 1000) / 1000 / DAYS)), fT = (t) => new Date(toLocal(t * 1000)).toISOString().slice(11, 16);
const mLab = (i) => `${MON[i % 12]} ${String(Math.floor(i / 12)).slice(2)}`;
const lin = (d0, d1, r0, r1) => (v) => r0 + ((v - d0) / (d1 - d0 || 1)) * (r1 - r0);
const stats = (items) => el("div", { class: "ev-chd" }, items.map(([v, l]) => el("div", {}, [el("b", {}, String(v)), el("span", {}, l)])));
const box = (kids, h) => { const d = el("div", { class: "ev-chart" }); return d; };
const sv = (w, h, kids) => S("svg", { width: w, height: h, class: "ev-chart", role: "img" }, kids);

// ---------------------------------------------------------------- shared filter state per tab
function filters(ds, spec, onChange) {
  const chAll = [...ds.CH, "SMS"], days = ds.EV.map((e) => e.dn), lo = Math.min(...days), hi = Math.max(...days);
  const F = { d0: null, d1: null, chs: new Set(chAll.map((_, i) => i)), sv: "all", dirs: new Set([0, 1, 2]), mdirs: new Set(["i", "o"]), src: new Set(spec.src ?? []), amin: 0 };
  const svOk = (p) => (F.sv === "all" ? true : F.sv === "s" ? p.saved : p.k !== "s" && p.k !== "b" ? true : false);
  F.day = (dn) => (F.d0 == null || dn >= F.d0) && (F.d1 == null || dn <= F.d1);
  F.okE = (e) => F.day(e.dn) && F.chs.has(e.ch) && F.dirs.has(e.d) && svOk(ds.PP[e.p]) && ds.PP[e.p].k !== "b";
  F.okT = (x) => F.day(x.dn) && F.mdirs.has(x.k) && (!spec.src || F.src.has(x.b)) && x.a >= F.amin;
  const upd = () => onChange(F);
  // plain single-select: a click keeps only that chip, clicking the only one on returns to all (shift-multi comes with shell/pick.js at merge)
  const single = (labels, keys, set) => { const all = [...keys], bs = labels.map((l, i) => chip(l, true, () => { const only = set.size === 1 && set.has(keys[i]); set.clear(); (only ? all : [keys[i]]).forEach((k) => set.add(k)); bs.forEach((b, j) => b.setAttribute("aria-pressed", String(set.has(keys[j])))); upd(); })); return bs; };
  const tl = spec.money ? ds.TX.map((x) => x.dn) : days, mn = spec.money ? Math.min(...tl) : lo, mx = spec.money ? Math.max(...tl) : hi;
  const kids = [
    el("label", { class: "ev-date" }, ["From", el("input", { type: "date", min: ymd(mn), max: ymd(mx), value: ymd(mn), onChange: (e) => { F.d0 = e.target.value ? dayOf(e.target.value) : null; upd(); } })]),
    el("label", { class: "ev-date" }, ["To", el("input", { type: "date", min: ymd(mn), max: ymd(mx), value: ymd(mx), onChange: (e) => { F.d1 = e.target.value ? dayOf(e.target.value) : null; upd(); } })]),
  ];
  if (spec.calls) {
    kids.push(...single([...ds.CH, "SMS"], chAll.map((_, i) => i), F.chs));
    kids.push(seg([{ key: "all", label: "All" }, { key: "s", label: "Saved" }, { key: "u", label: "Not saved" }], "all", (k) => { F.sv = k; upd(); }, "Saved or not").node);
    kids.push(...single(["Received", "Made", "Missed"], [0, 1, 2], F.dirs));
  }
  if (spec.money) {
    kids.push(chip("Money in", true, (on) => { on ? F.mdirs.add("i") : F.mdirs.delete("i"); upd(); }), chip("Money out", true, (on) => { on ? F.mdirs.add("o") : F.mdirs.delete("o"); upd(); }));
    kids.push(...spec.src.map((s) => chip(s, true, (on) => { on ? F.src.add(s) : F.src.delete(s); upd(); })));
    kids.push(el("label", { class: "ev-date" }, ["At least ₹", el("input", { type: "number", min: 0, step: 100, value: 0, style: "width:84px", onChange: (e) => { F.amin = Math.max(0, +e.target.value || 0); upd(); } })]));
  }
  return { F, node: el("div", { class: "filters no-print", role: "group", "aria-label": "Filters", style: "margin-bottom:var(--s4)" }, kids) };
}

// ---------------------------------------------------------------- person drawer and tooltip
function personFields(ds, id) {
  const p = ds.PP[id], s = ds.ST[id], chs = Object.entries(s.ch).sort((a, b) => b[1] - a[1]);
  return { Contact: p.saved ? "Saved contact" : p.k === "b" ? "Not in contacts (sender id)" : "Not in contacts", Number: p.raw, Calls: `${s.ci} received · ${s.co} made · ${s.cm} missed`, "Connected calls": s.conn, "Talk time": s.talk ? dur(s.talk) : "none", "Longest call": s.long ? dur(s.long) : "none", "Night calls (00:00 to 05:59)": s.night, Messages: `${s.mi} received · ${s.mo} sent`, "First contact": fD(s.first), "Last contact": fD(s.last), Channels: chs.map(([k, v]) => `${k} ${v}`).join(" · ") };
}
const personRows = (ds, id) => Object.entries(personFields(ds, id)).filter(([k]) => ["Contact", "Number", "Calls", "Talk time", "Messages", "First contact", "Last contact"].includes(k));
export const openPerson = (app, ds, id) => app.openRecord({ ModuleId: "mobile.people", SubArtifact: "Person", Fields: personFields(ds, id) }, { title: ds.PP[id].l, siblings: [] });

// ---------------------------------------------------------------- CALLS
function agg(ds, F, pred) {
  const a = new Map();
  for (const e of ds.CALLS) {
    if (!F.okE(e) || (pred && !pred(e))) continue;
    let o = a.get(e.p); if (!o) a.set(e.p, (o = { p: e.p, n: 0, night: 0, talk: 0, long: 0, c: 0, i: 0, o: 0, m: 0, last: 0 }));
    o.n++; if (e.hr < 6) o.night++; if (e.u > 0) { o.c++; o.talk += e.u; o.long = Math.max(o.long, e.u); }
    if (e.d === 0) o.i++; else if (e.d === 1) o.o++; else o.m++; o.last = Math.max(o.last, e.t);
  }
  return [...a.values()];
}
const BK = [["under 30s", 1, 30], ["30s to 1m", 30, 60], ["1 to 2m", 60, 120], ["2 to 5m", 120, 300], ["5 to 10m", 300, 600], ["10 to 30m", 600, 1800], ["30m and over", 1800, 1e9]];

function callsTab(host, app, ds) {
  const cards = [];
  let metric = "n";
  const f = filters(ds, { calls: true }, () => cards.forEach((c) => c.draw()));
  const F = f.F;
  const M = { night: ["Night calls", (o) => o.night, (o) => `${o.night} night call${o.night === 1 ? "" : "s"}`], n: ["Number of calls", (o) => o.n, (o) => `${o.n} calls`], talk: ["Talk time", (o) => o.talk, (o) => `${dur(o.talk)} · longest ${dur(o.long)}`] };
  const metricSeg = seg(Object.entries(M).map(([k, v]) => ({ key: k, label: v[0] })), metric, (k) => { metric = k; who.draw(); }, "Rank by");
  const who = svgCard({ title: "Who called, and for how long", sub: "People ranked by the chosen measure. Saved contacts by name; numbers not in the address book in amber. Click a person for details.", ctrl: [metricSeg.node], empty: "No calls match these filters.",
    draw(W, c) {
      const [, val, txt] = M[metric], a = agg(ds, F), rows = a.filter((o) => val(o) > 0).sort((x, y) => val(y) - val(x) || y.n - x.n).slice(0, 12);
      if (!rows.length) return null;
      const rh = 32, L = Math.min(240, W * 0.32), Rr = Math.min(230, W * 0.3), mx = Math.max(...rows.map(val)), x = lin(0, mx * 1.05, L, W - Rr), H = rows.length * rh + 8, svg = sv(W, H);
      rows.forEach((o, k) => {
        const y = 4 + k * rh + rh / 2, p = ds.PP[o.p], g = S("g", { "data-hit": "", tabindex: "0", role: "button", "aria-label": `${p.l}: ${txt(o)}`, style: "cursor:pointer" });
        g.append(S("rect", { x: 0, y: y - rh / 2, width: W, height: rh, fill: "transparent" }), S("text", { x: 0, y: y + 4, class: "lab", fill: p.saved ? "var(--label-1)" : "var(--sev-medium)" }, clip(p.l, Math.floor(L / 7.4))),
          S("rect", { x: L, y: y - 7, width: W - Rr - L, height: 14, rx: 5, fill: "var(--fill-2)" }), S("rect", { x: L, y: y - 7, width: Math.max(3, x(val(o)) - L), height: 14, rx: 5, fill: p.saved ? "var(--tint)" : "var(--sev-medium)" }), S("text", { x: W, y: y + 4, "text-anchor": "end", class: "val" }, txt(o)));
        g.addEventListener("pointermove", (e) => tipShow(e, p.l, personRows(ds, o.p))); g.addEventListener("pointerleave", tipHide); g.addEventListener("click", () => openPerson(app, ds, o.p)); g.addEventListener("keydown", (e) => e.key === "Enter" && openPerson(app, ds, o.p));
        svg.appendChild(g);
      });
      c.head?.replaceChildren(); return svg;
    } });
  const heat = svgCard({ title: "When calls happen", sub: "Calls by weekday and hour of the day, in the report's time zone. The strip marks the night hours, 00:00 to 05:59.", empty: "No calls match these filters.",
    draw(W) {
      const g = Array.from({ length: 7 }, () => new Array(24).fill(0)); let n = 0;
      for (const e of ds.CALLS) { if (!F.okE(e)) continue; g[e.wd][e.hr]++; n++; }
      if (!n) return null;
      const mx = Math.max(1, ...g.flat()), L = 44, T = 22, cw = (W - L - 4) / 24, ch = Math.min(34, Math.max(22, cw * 0.9)), H = T + 7 * ch + 24, svg = sv(W, H);
      svg.append(S("rect", { x: L, y: 2, width: cw * 6, height: 6, rx: 3, fill: "var(--sev-medium)", opacity: 0.8 }), S("text", { x: L + cw * 3, y: 19, "text-anchor": "middle", fill: "var(--sev-medium)" }, "night"));
      for (let j = 0; j < 24; j += 3) svg.appendChild(S("text", { x: L + j * cw + cw / 2, y: H - 6, "text-anchor": "middle" }, pad(j)));
      g.forEach((r, i) => { svg.appendChild(S("text", { x: 0, y: T + i * ch + ch / 2 + 4, class: "lab" }, WDN[i])); r.forEach((v, j) => { const c = S("rect", { x: L + j * cw + 1, y: T + i * ch + 1, width: cw - 2, height: ch - 2, rx: 3, fill: v ? "var(--tint)" : "var(--fill-2)", opacity: v ? 0.18 + 0.82 * Math.sqrt(v / mx) : 1, "data-hit": "" }); c.addEventListener("pointermove", (e) => tipShow(e, `${WDN[i]} ${pad(j)}:00 to ${pad(j)}:59`, [["Calls", v]])); c.addEventListener("pointerleave", tipHide); svg.appendChild(c); }); });
      return svg;
    } });
  const night = svgCard({ title: "Night calls by person, month by month", sub: "Calls between 00:00 and 05:59. The six people with the most night calls get a colour; everyone else is grey.", empty: "No night calls match these filters.",
    draw(W) {
      const ev = ds.CALLS.filter((e) => F.okE(e) && e.hr < 6);
      if (!ev.length) return null;
      const tot = new Map(); ev.forEach((e) => tot.set(e.p, (tot.get(e.p) || 0) + 1));
      const top = [...tot].sort((a, b) => b[1] - a[1]).slice(0, 6).map((x) => x[0]), ti = new Map(top.map((p, i) => [p, i])), mis = ev.map((e) => e.mi), m0 = Math.min(...mis), nm = Math.max(...mis) - m0 + 1;
      const B = Array.from({ length: nm }, () => new Array(7).fill(0)); ev.forEach((e) => { B[e.mi - m0][ti.has(e.p) ? ti.get(e.p) : 6]++; });
      const hh = 310, L = 34, Bm = 78, T = 10, mx = Math.max(...B.map(sum)), x = lin(0, nm, L, W - 4), y = lin(0, mx * 1.05, hh - Bm, T), bw = Math.max(3, (W - L - 4) / nm - 3), svg = sv(W, hh), col = (i) => (i < 6 ? `var(${SERIES[i]})` : "var(--label-4)");
      for (let k = 0; k <= 4; k++) { const v = Math.round((mx * 1.05 * k) / 4); svg.append(S("line", { class: "grd", x1: L, x2: W, y1: y(v), y2: y(v), stroke: "var(--hairline)" }), S("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, v)); }
      B.forEach((r, k) => { let acc = 0; const rows = r.map((v, i) => (v ? [i < 6 ? ds.PP[top[i]].l : "Everyone else", v] : null)).filter(Boolean); const g = S("g", { "data-hit": "" }); g.append(S("rect", { x: x(k), y: T, width: bw, height: hh - Bm - T, fill: "transparent" }));
        r.forEach((v, i) => { if (!v) return; const y0 = y(acc), y1 = y(acc + v); acc += v; g.appendChild(S("rect", { x: x(k), y: y1, width: bw, height: Math.max(1, y0 - y1 - 1), rx: 1.5, fill: col(i) })); });
        g.addEventListener("pointermove", (e) => tipShow(e, mLab(m0 + k), [...rows, ["Night calls", sum(r)]])); g.addEventListener("pointerleave", tipHide); svg.appendChild(g); });
      for (let k = 0; k < nm; k += Math.ceil(nm / (W / 58))) svg.appendChild(S("text", { x: x(k) + bw / 2, y: hh - Bm + 16, "text-anchor": "middle" }, mLab(m0 + k)));
      [...top, null].forEach((p, i) => { const cw = (W - L) / 4, lx = L + (i % 4) * cw, ly = hh - 34 + Math.floor(i / 4) * 18; svg.append(S("rect", { x: lx, y: ly, width: 10, height: 10, rx: 3, fill: col(i) }), S("text", { x: lx + 15, y: ly + 9 }, clip(p == null ? "Everyone else" : ds.PP[p].l, Math.max(8, Math.floor(cw / 7.5) - 3)))); });
      return svg;
    } });
  const dist = svgCard({ title: "How long calls last", sub: "Connected calls by length. Blue: saved contacts. Amber: numbers not in the address book.", empty: "No connected calls match these filters.",
    draw(W) {
      const ev = ds.CALLS.filter((e) => F.okE(e) && e.u > 0), b = BK.map(() => ({ s: 0, u: 0, talk: 0 }));
      ev.forEach((e) => { const i = BK.findIndex((k) => e.u >= k[1] && e.u < k[2]); b[i][ds.PP[e.p].saved ? "s" : "u"]++; b[i].talk += e.u; });
      if (!ev.length) return null;
      const hh = 280, L = 34, Bm = 46, T = 14, mx = Math.max(...b.map((k) => k.s + k.u)), x = lin(0, BK.length, L, W - 4), y = lin(0, mx * 1.1, hh - Bm, T), bw = (W - L - 4) / BK.length - 10, svg = sv(W, hh);
      b.forEach((k, i) => { const X = x(i) + 5, g = S("g", { "data-hit": "" }); g.append(S("rect", { x: X, y: T, width: bw, height: hh - Bm - T, fill: "transparent" }));
        if (k.s) g.appendChild(S("rect", { x: X, y: y(k.s), width: bw, height: y(0) - y(k.s), rx: 3, fill: "var(--tint)" })); if (k.u) g.appendChild(S("rect", { x: X, y: y(k.s + k.u), width: bw, height: y(k.s) - y(k.s + k.u), rx: 3, fill: "var(--sev-medium)" }));
        g.append(S("text", { x: X + bw / 2, y: y(k.s + k.u) - 4, "text-anchor": "middle", class: "val" }, k.s + k.u || ""), S("text", { x: X + bw / 2, y: hh - 26, "text-anchor": "middle", class: "lab" }, BK[i][0]), S("text", { x: X + bw / 2, y: hh - 10, "text-anchor": "middle" }, k.talk ? dur(k.talk) : ""));
        g.addEventListener("pointermove", (e) => tipShow(e, BK[i][0], [["Saved", k.s], ["Not saved", k.u], ["Talk time", k.talk ? dur(k.talk) : ""]])); g.addEventListener("pointerleave", tipHide); svg.appendChild(g); });
      return svg;
    } });
  const unsaved = vizCard({ title: "Numbers not in the address book", sub: "The unsaved numbers with the most calls. Click a row for details." });
  unsaved.draw = () => {
    const a = agg(ds, F, (e) => ds.PP[e.p].k === "u").sort((x, y) => y.n - x.n || y.talk - x.talk), rows = a.slice(0, 10);
    clear(unsaved.body);
    if (!rows.length) { unsaved.body.appendChild(el("p", { class: "t-subhead c-3", style: "padding:var(--s4)" }, "No calls from unsaved numbers match these filters.")); return; }
    const mx = rows[0].n;
    unsaved.body.append(stats([[fmt(a.length), "numbers not in the address book"], [fmt(sum(a.map((o) => o.n))), "calls with them"]]), el("table", { class: "ev-tb" }, [el("thead", {}, el("tr", {}, ["Number", "Calls", "", "Received / made / missed", "Talk time", "Night", "Last call"].map((t) => el("th", {}, t)))),
      el("tbody", {}, rows.map((o) => el("tr", { class: "click", tabindex: "0", onClick: () => openPerson(app, ds, o.p), onKeydown: (e) => e.key === "Enter" && openPerson(app, ds, o.p) }, [el("td", { class: "mono" }, ds.PP[o.p].l), el("td", {}, el("b", {}, String(o.n))), el("td", { style: "width:20%" }, el("i", { class: "ev-mbar", style: `width:${Math.max(4, (o.n / mx) * 100)}%` })), el("td", {}, `${o.i} / ${o.o} / ${o.m}`), el("td", {}, o.talk ? dur(o.talk) : "none"), el("td", {}, o.night ? String(o.night) : ""), el("td", { class: "mono" }, fD(o.last))])))]));
  };
  cards.push(who, heat, night, dist, unsaved);
  host.append(f.node, el("div", { class: "stack gap5" }, [who.node, heat.node, el("div", { class: "dev-grid" }, [night.node, dist.node]), unsaved.node]));
  requestAnimationFrame(() => cards.forEach((c) => c.draw()));
  return { redraw: () => cards.forEach((c) => c.draw()) };
}

// ---------------------------------------------------------------- NETWORK (owner in the centre, channels ring, people by main channel)
function networkTab(host, app, ds) {
  const st = { min: 1, q: "", hov: null, sel: null, pins: new Map() };
  let cols = [], hdrsSig = null;
  let G = null, cal = null, nodes = [], links = [], fitted = false, last = { clientX: 0, clientY: 0 }, lastClick = { n: null, t: 0 }, C = {};
  const hdrs = el("div", { class: "hd2" }), gh = el("div", { class: "dev-net" });
  const mv = el("b", {}, "1");
  const f = filters(ds, { calls: true }, () => build());
  const card = vizCard({ title: "Call network", sub: "Calls only. The owner, then each channel, then people in columns by how often they called. Drag a node and it stays; double-click releases it. Hover for details, click a person for the full record.",
    onZoom: (z) => G?.zoom(G.zoom() * z, 250), onReset: () => G?.zoomToFit(300, 50), onExpand: () => setTimeout(() => { G?.width(gh.clientWidth).height(gh.clientHeight); G?.zoomToFit(300, 50); }, 120),
    extraTools: [el("button", { type: "button", class: "txt", title: "Release every dragged node", "aria-label": "Release every dragged node", onClick: () => { st.pins.clear(); nodes.forEach((n) => { if (!n.hub && !n.ghost) n.fx = n.fy = undefined; }); cal?.relayout(); } }, "Unpin")],
    ctrl: [el("label", { class: "ev-date" }, ["At least ", mv, " calls", el("input", { type: "range", min: 1, max: 20, value: 1, "aria-label": "Minimum calls", style: "width:140px", onInput: (e) => { st.min = +e.target.value; mv.textContent = e.target.value; build(); } })]),
      el("input", { type: "search", class: "ev-select", placeholder: "Find a person", "aria-label": "Find a person", style: "margin-left:auto", onInput: (e) => { st.q = e.target.value.trim().toLowerCase(); } })] });
  const chName = (i) => (i === ds.SMS ? "SMS" : ds.CH[i]), chCol = (i) => rgbVar(SERIES[i % SERIES.length]);
  const stat = el("div", {});
  card.body.append(stat, gh);
  card.body.style.overflow = "hidden";
  const legend = el("div", { class: "ev-leg" }, [...[...ds.CH, "SMS"].map((k, i) => el("span", {}, [el("i", { style: `background:var(${SERIES[i % SERIES.length]})` }), k])), el("span", {}, [el("i", { style: "background:var(--label-1)" }), "saved contact"]), el("span", {}, [el("i", { style: "border:2px solid var(--label-2)" }), "not saved"])]);
  card.node.appendChild(legend);
  const TIERS = [["Inner circle", "20+ calls", (t) => t >= 20], ["Regular", "10 to 19", (t) => t >= 10 && t < 20], ["Occasional", "3 to 9", (t) => t >= 3 && t < 10], ["One-offs", "1 or 2", (t) => t < 3]];
  // one tier column: people in rows of up to six, the busiest nearest the channels
  const place = (list, col, ci) => {
    const R = 22, SX = 44, SY = 28, ns = Math.min(6, Math.ceil(list.length / R) || 1), mr = Math.max(5, ...list.map((n) => n.r)), sx = Math.max(SX, mr * 2 + 14), rows = [];
    for (let i = 0; i < list.length; i += ns) { const g = list.slice(i, i + ns); rows.push({ g, h: Math.max(SY, Math.max(...g.map((n) => n.r)) * 2 + 8) }); }
    let y = -rows.reduce((a, r) => a + r.h, 0) / 2;
    rows.forEach((r, ri) => { r.g.forEach((n, k) => { const sc = ns - 1 - k; n.col = ci; n.tx = col.x + (sc - (ns - 1) / 2) * sx; n.ty = y + r.h / 2; n.lab = sc === ns - 1 && ri < 12; n.lr = ri; n.rh = r.h; }); y += r.h; });
    col.half = ((ns - 1) * sx) / 2;
  };
  const layoutFlow = (ch, pe) => {
    cols = [{ label: "Phone owner", x: 0, half: 0 }, { label: "Channels", noun: "channels", x: 210, half: 0, n: ch.length }];
    const gy = Math.max(78, 2 * Math.max(...ch.map((c) => c.r), 0) + 26), rank = new Map(ch.map((c, i) => [c.ch, i]));
    ch.forEach((c, i) => { c.tx = 210; c.ty = (i - (ch.length - 1) / 2) * gy; });
    let x = 210;
    TIERS.forEach(([label, sub, f], ti) => {
      const l = pe.filter((n) => f(n.o.t)).sort((a, b) => rank.get(primary(a.o)) - rank.get(primary(b.o)) || b.o.t - a.o.t);
      if (!l.length) return;
      const col = { label, sub, x: 0, half: 0, n: l.length };
      place(l, col, ti + 2);
      col.x = x + (cols.length > 2 ? cols[cols.length - 1].half : 0) + 170 + col.half; x = col.x; cols.push(col);
      l.forEach((n) => { n.tx += col.x; });
    });
  };
  const bez = (l) => { const a = l.source, b = l.target, sx = a.x + (a.r || 15) + 2, ex = b.x - (b.r || 5) - 2, dx = (ex - sx) * 0.5; return [sx, a.y, sx + dx, a.y, ex - dx, b.y, ex, b.y]; };
  // column headings follow the graph's pan and zoom
  const hdrsUpdate = () => {
    if (!G) return;
    const w = gh.clientWidth, items = cols.map((c) => ({ c, x: Math.round(G.graph2ScreenCoords(c.x, 0).x) })).filter(({ x }) => x >= -60 && x <= w + 60), sig = items.map(({ c, x }) => `${c.label}|${x}`).join(";");
    if (sig === hdrsSig) return;
    hdrsSig = sig;
    hdrs.replaceChildren(...items.map(({ c, x }) => el("div", { style: `left:${x}px` }, [el("b", {}, c.label), c.n != null ? el("span", {}, [`${c.n} ${c.noun || "people"}`, c.sub ? [el("br"), c.sub] : null].flat()) : null])));
  };
  const primary = (o) => +Object.entries(o.ch).sort((a, b) => b[1] - a[1])[0][0];
  function build() {
    const F = f.F, per = new Map();
    for (const e of ds.CALLS) { if (!F.okE(e)) continue; let o = per.get(e.p); if (!o) per.set(e.p, (o = { p: e.p, t: 0, ch: {}, i: 0, o: 0, m: 0, talk: 0 })); o.t++; o.ch[e.ch] = (o.ch[e.ch] || 0) + 1; if (e.d === 0) o.i++; else if (e.d === 1) o.o++; else o.m++; o.talk += e.u; }
    const people = [...per.values()].filter((o) => o.t >= st.min), cs = new Map(); people.forEach((o) => { for (const c in o.ch) cs.set(+c, (cs.get(+c) || 0) + o.ch[c]); });
    const chs = [...cs].map(([c, n]) => ({ id: `c${c}`, ch: c, tot: n, r: 15 + Math.sqrt(n) * 0.75 })).sort((a, b) => b.tot - a.tot), pe = people.map((o) => ({ id: `p${o.p}`, p: o.p, o, r: 3.5 + Math.sqrt(o.t) * 1.05 }));
    layoutFlow(chs, pe);
    const me = { id: "me", hub: 1, fx: 0, fy: 0, x: 0, y: 0, tx: 0, ty: 0, r: 18 };
    nodes = [me, ...chs, ...pe]; links = [];
    { const lx = Math.max(...cols.map((c) => c.x + c.half)); nodes.push({ id: "ghost", ghost: 1, x: lx + 190, y: 0, fx: lx + 190, fy: 0, r: 1 }); }
    chs.forEach((c) => links.push({ source: "me", target: c.id, n: c.tot, kind: "mc", ch: c.ch }));
    pe.forEach((n) => Object.entries(n.o.ch).forEach(([c, v]) => links.push({ source: `c${c}`, target: n.id, n: v, kind: "cp", ch: +c })));
    nodes.forEach((n) => { if (n.hub) return; if (n.ghost) return; const pn = st.pins.get(n.id); if (pn) { n.x = n.fx = pn.x; n.y = n.fy = pn.y; } else { n.x = n.tx + (Math.random() - 0.5) * 30; n.y = n.ty + (Math.random() - 0.5) * 30; } n.vx = n.vy = 0; });
    stat.replaceChildren(stats([[fmt(people.length), "people"], [fmt(chs.length), "channels"], [fmt(sum(people.map((o) => o.t))), "calls shown"]]));
    hdrsSig = null;
    if (G) { fitted = false; G.graphData({ nodes, links }); }
  }
  const active = () => st.sel ?? st.hov;
  function ensure() {
    if (G) return;
    const still = globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
    G = new ForceGraph(gh).backgroundColor("rgba(0,0,0,0)").nodeRelSize(1).d3VelocityDecay(0.4).nodeLabel(() => "").linkLabel(() => "").enableZoomInteraction(false)
      .onRenderFramePre(() => { C = { tint: rgbVar("--tint"), l1: rgbVar("--label-1"), l2: rgbVar("--label-2"), bg: rgbVar("--canvas"), data: rgbVar("--data") }; })
      .linkCanvasObjectMode(() => "replace")
      .linkCanvasObject((l, g, s) => { const a = active(), hh = a != null && (l.source.id === a || l.target.id === a), dim = a != null && !hh; g.beginPath(); { const c = bez(l); g.moveTo(c[0], c[1]); g.bezierCurveTo(c[2], c[3], c[4], c[5], c[6], c[7]); } g.strokeStyle = chCol(l.ch); g.globalAlpha = hh ? 0.95 : dim ? 0.05 : l.kind === "mc" ? 0.55 : 0.3; g.lineWidth = ((hh ? 1.5 : 0.9) * (0.7 + Math.log2(1 + l.n) * 0.33)) / Math.max(0.8, Math.min(s, 2)); g.lineCap = "round"; g.stroke(); g.globalAlpha = 1; })
      .nodeCanvasObject((n, g, s) => {
        if (n.ghost) return;
        const z = Math.min(s, 2.5);
        if (n.hub) { g.beginPath(); g.arc(n.x, n.y, 18, 0, 7); g.fillStyle = C.tint; g.fill(); g.fillStyle = C.bg; g.font = `600 11px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText("Owner", n.x, n.y); return; }
        if (n.ch != null) { g.beginPath(); g.arc(n.x, n.y, n.r, 0, 7); g.fillStyle = C.bg; g.fill(); g.lineWidth = 4 / z; g.strokeStyle = chCol(n.ch); g.stroke(); g.fillStyle = C.l1; g.font = `600 ${11 / z}px ${FONT_STACK}`; g.textAlign = "center"; g.textBaseline = "middle"; g.fillText(fmt(n.tot), n.x, n.y); g.textBaseline = "top"; g.font = `600 ${12 / z}px ${FONT_STACK}`; g.fillStyle = chCol(n.ch); g.fillText(chName(n.ch), n.x, n.y + n.r + 4 / z); return; }
        const p = ds.PP[n.p], r = n.r, act = n.id === active(), m = st.q && (p.l + p.raw).toLowerCase().includes(st.q);
        g.globalAlpha = st.q && !m ? 0.15 : 1; g.lineWidth = 1.6 / z;
        if (act || m) { g.beginPath(); g.arc(n.x, n.y, r + 4, 0, 7); g.strokeStyle = C.tint; g.lineWidth = 2 / z; g.stroke(); g.lineWidth = 1.6 / z; }
        g.beginPath(); g.arc(n.x, n.y, r, 0, 7); if (p.saved) { g.fillStyle = C.l1; g.fill(); } else { g.fillStyle = C.bg; g.fill(); g.strokeStyle = C.l2; g.stroke(); }
        const Kk = n.lr == null ? 1 : Math.max(1, Math.ceil(16 / (n.rh * s)));
        if ((n.lab && n.lr % Kk === 0) || act || m || (s > 2.4 && n.o.t >= 3)) { g.font = `${12 / z}px ${FONT_STACK}`; g.lineWidth = 3 / z; g.strokeStyle = C.bg; g.lineJoin = "round"; const t = clip(p.l, 24), tx = n.x + r + 8 / z, ty = n.y; g.textAlign = "left"; g.textBaseline = "middle"; g.strokeText(t, tx, ty); g.fillStyle = act || m ? C.l1 : C.l2; g.fillText(t, tx, ty); }
        g.globalAlpha = 1;
      })
      .nodePointerAreaPaint((n, c, g) => { if (n.ghost) return; g.fillStyle = c; g.beginPath(); g.arc(n.x, n.y, Math.max(n.r || 8, 7) + 2, 0, 7); g.fill(); })
      .onNodeHover((n) => { if (n?.ghost) n = null; st.hov = n && !n.hub ? n.id : null; gh.style.cursor = n && !n.hub ? "grab" : ""; if (n?.p != null) tipShow(last, ds.PP[n.p].l, personRows(ds, n.p)); else if (n?.ch != null) tipShow(last, chName(n.ch), [["Calls shown", n.tot]]); else tipHide(); })
      .onNodeDragEnd((n) => { if (n.hub || n.ghost) return; n.fx = n.x; n.fy = n.y; st.pins.set(n.id, { x: n.x, y: n.y }); })
      .onNodeClick((n) => { if (n.hub || n.ghost) return; if (n.p != null) { st.sel = n.id; openPerson(app, ds, n.p); } else st.sel = st.sel === n.id ? null : n.id; })
      .onBackgroundClick(() => { st.sel = null; })
      .onRenderFramePost(() => hdrsUpdate());
    gh.append(hdrs);
    gh.addEventListener("pointermove", (e) => { last = e; });
    gh.addEventListener("pointerleave", tipHide);
    gh.addEventListener("wheel", (e) => { if (!e.ctrlKey) return; e.preventDefault(); G.zoom(Math.max(0.2, Math.min(8, G.zoom() * Math.exp(-e.deltaY * 0.01))), 0); }, { passive: false });
    G.d3Force("center", null); G.d3Force("charge").strength(0); G.d3Force("link").strength(0);
    let ns = []; const pull = (a) => { const k = Math.max(a, 0.1); ns.forEach((n) => { if (n.hub || n.fx != null) return; n.vx += (n.tx - n.x) * 0.4 * k; n.vy += (n.ty - n.y) * 0.4 * k; }); }; pull.initialize = (a) => { ns = a; }; G.d3Force("pull", pull);
    // ponytail: O(n^2) pairwise spacing, fine to a few thousand dots
    const col = (a) => { for (let i = 0; i < ns.length; i++) { const p = ns[i]; if (p.hub) continue; for (let j = i + 1; j < ns.length; j++) { const q = ns[j]; if (q.hub) continue; const dx = p.x - q.x; if (Math.abs(dx) > 70) continue; const dy = p.y - q.y, d = Math.hypot(dx, dy) || 0.5, m = (p.r || 8) + (q.r || 8) + 3; if (d < m) { const k = ((m - d) / d) * 0.12 * Math.max(a, 0.15); if (p.fx == null) { p.vx += dx * k; p.vy += dy * k; } if (q.fx == null) { q.vx -= dx * k; q.vy -= dy * k; } } } } }; col.initialize = (a) => { ns = a; }; G.d3Force("collide", col);
    new ResizeObserver(() => { if (gh.clientWidth) G.width(gh.clientWidth).height(gh.clientHeight); }).observe(gh);
    G.width(gh.clientWidth).height(gh.clientHeight);
    // repaint on hover and selection only; the layout is computed once, then frozen (graph-calm)
    for (const k of ["onNodeHover", "onNodeClick", "onBackgroundClick"]) { const h = G[k](); G[k]((...a) => { h?.(...a); cal.redraw(); }); }
    cal = calm(G, { settle: () => { if (!fitted) { fitted = true; G.zoomToFit(450, 50); } } });
    G.graphData({ nodes, links });
  }
  host.append(f.node, card.node);
  build();
  requestAnimationFrame(() => { ensure(); G.width(gh.clientWidth).height(gh.clientHeight); });
  return { unmount() { G?.pauseAnimation(); tipHide(); } };
}

// ---------------------------------------------------------------- MONEY (bank and UPI texts; belongs to the sender of the message, not to a person)
function moneyTab(host, app, ds) {
  const TX = ds.TX;
  if (!TX.length) { host.appendChild(emptyState("No bank or UPI messages were found on this phone.")); return {}; }
  const src = [...new Set(TX.map((x) => x.b))].sort(), cards = [];
  const f = filters(ds, { money: true, src }, () => cards.forEach((c) => c.draw())), F = f.F;
  const mi = TX.map((x) => x.mi), M0 = Math.min(...mi), NM = Math.max(...mi) - M0 + 1, tot = (l) => sum(l.map((x) => x.a)), pick = () => TX.filter(F.okT);
  const monthly = (l) => { const a = new Array(NM).fill(0), n = new Array(NM).fill(0); l.forEach((x) => { a[x.mi - M0] += x.a; n[x.mi - M0]++; }); return { a, n }; };
  const totals = (l) => { const i = l.filter((x) => x.k === "i"), o = l.filter((x) => x.k === "o"); return stats([[inr(tot(o)), `money out · ${o.length} transactions`], [inr(tot(i)), `money in · ${i.length} transactions`], [inrS(tot(i) - tot(o)), "net, in minus out"]]); };
  let sep = false;
  const sepSeg = seg([{ key: "0", label: "Same scale" }, { key: "1", label: "Out on its own scale" }], "0", (k) => { sep = k === "1"; line.draw(); }, "Scale");
  const line = svgCard({ title: "Money in and out, by month", sub: "Read from bank and UPI messages. Credits are loosely read: IPO and refund notices can be counted as money in.", ctrl: [sepSeg.node], empty: "No transactions match these filters.",
    draw(W) {
      const l = pick(); if (!l.length) return null;
      const MO = monthly(l.filter((x) => x.k === "o")), MI = monthly(l.filter((x) => x.k === "i")), hh = 320, L = 54, R = 70, T = 12, B = 26, x = lin(0, NM - 1, L, W - R), mx = Math.max(1, ...MO.a, ...MI.a), y = lin(0, mx * 1.08, hh - B, T), svg = sv(W, hh);
      for (let k = 0; k <= 4; k++) { const v = (mx * 1.08 * k) / 4; svg.append(S("line", { class: "grd", x1: L, x2: W - R, y1: y(v), y2: y(v), stroke: "var(--hairline)" }), S("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end" }, cmp(v))); }
      for (let i = 0; i < NM; i += Math.ceil(NM / (W / 60))) svg.appendChild(S("text", { x: x(i), y: hh - 6, "text-anchor": "middle" }, mLab(M0 + i)));
      const omx = Math.max(1, ...MO.a) * 1.15, yo = sep ? lin(0, omx, hh - B, T) : y, pi = MI.a.map((v, i) => [x(i), y(v)]), po = MO.a.map((v, i) => [x(i), yo(v)]);
      const path = (pts) => pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join("");
      svg.append(S("path", { d: path(pi), fill: "none", stroke: "var(--sev-low)", "stroke-width": 2.5 }), S("path", { d: path(po), fill: "none", stroke: "var(--sev-medium)", "stroke-width": 2.5 }));
      pi.forEach((p) => svg.appendChild(S("circle", { cx: p[0], cy: p[1], r: 3.5, fill: "var(--sev-low)" }))); po.forEach((p) => svg.appendChild(S("circle", { cx: p[0], cy: p[1], r: 3.5, fill: "var(--sev-medium)" })));
      svg.append(S("text", { x: W - R + 8, y: pi.at(-1)[1] + 4, class: "lab", fill: "var(--sev-low)" }, "in"), S("text", { x: W - R + 8, y: po.at(-1)[1] + 4, class: "lab", fill: "var(--sev-medium)" }, "out"));
      const hit = S("rect", { x: L, y: T, width: W - R - L, height: hh - B - T, fill: "transparent", "data-hit": "" });
      hit.addEventListener("pointermove", (e) => { const r = svg.getBoundingClientRect(), px = (e.clientX - r.left) * (W / r.width); let b = 0, bd = 1e9; pi.forEach((p, i) => { const d = Math.abs(p[0] - px); if (d < bd) { bd = d; b = i; } }); tipShow(e, mLab(M0 + b), [["Money in", `${inr(MI.a[b])} (${MI.n[b]})`], ["Money out", `${inr(MO.a[b])} (${MO.n[b]})`]]); });
      hit.addEventListener("pointerleave", tipHide); svg.appendChild(hit);
      return svg;
    } });
  const table = vizCard({ title: "Month by month", sub: "Totals and counts per calendar month." });
  table.draw = () => {
    clear(table.body); const l = pick(); if (!l.length) { table.body.appendChild(el("p", { class: "t-subhead c-3", style: "padding:var(--s4)" }, "No transactions match these filters.")); return; }
    const li = l.filter((x) => x.k === "i"), lo = l.filter((x) => x.k === "o"), MO = monthly(lo), MI = monthly(li), rows = [];
    for (let i = NM - 1; i >= 0; i--) if (MI.n[i] || MO.n[i]) rows.push(el("tr", {}, [el("td", {}, mLab(M0 + i)), el("td", { class: "tone-good" }, inr(MI.a[i])), el("td", { class: "c-3" }, String(MI.n[i])), el("td", { class: "tone-warn" }, inr(MO.a[i])), el("td", { class: "c-3" }, String(MO.n[i])), el("td", {}, inrS(MI.a[i] - MO.a[i]))]));
    table.body.appendChild(el("table", { class: "ev-tb" }, [el("thead", {}, el("tr", {}, ["Month", "Money in", "No.", "Money out", "No.", "Net"].map((t) => el("th", {}, t)))), el("tbody", {}, rows), el("tfoot", {}, el("tr", {}, [el("td", {}, el("b", {}, "Total")), el("td", { class: "tone-good" }, el("b", {}, inr(tot(li)))), el("td", {}, String(li.length)), el("td", { class: "tone-warn" }, el("b", {}, inr(tot(lo)))), el("td", {}, String(lo.length)), el("td", {}, el("b", {}, inrS(tot(li) - tot(lo))))]))]));
  };
  const largest = vizCard({ title: "Largest transactions", sub: 'The ten biggest amounts. "From the message" is the name written in the text, not an address-book match.' });
  largest.draw = () => {
    clear(largest.body); const l = pick().sort((a, b) => b.a - a.a).slice(0, 10); if (!l.length) { largest.body.appendChild(el("p", { class: "t-subhead c-3", style: "padding:var(--s4)" }, "No transactions match these filters.")); return; }
    largest.body.appendChild(el("table", { class: "ev-tb" }, [el("thead", {}, el("tr", {}, ["Date", "Direction", "Amount", "Sender of the message", "From the message"].map((t) => el("th", {}, t)))), el("tbody", {}, l.map((x) => el("tr", {}, [el("td", { class: "mono" }, `${fD(x.t)} ${fT(x.t)}`), el("td", { class: x.k === "i" ? "tone-good" : "tone-warn" }, x.k === "i" ? "Money in" : "Money out"), el("td", {}, el("b", {}, inr(x.a))), el("td", { class: "mono" }, x.b), el("td", {}, x.p || el("span", { class: "c-3" }, "not named"))])))]));
  };
  const bySender = svgCard({ title: "By sender of the message", sub: "Which bank or UPI sender the text came from (the short sender id on the SMS). Money belongs to the sender, not to a person.", empty: "No transactions match these filters.",
    draw(W) {
      const m = new Map(); pick().forEach((x) => { let o = m.get(x.b); if (!o) m.set(x.b, (o = { k: x.b, i: 0, o: 0, ni: 0, no: 0 })); if (x.k === "i") { o.i += x.a; o.ni++; } else { o.o += x.a; o.no++; } });
      const rows = [...m.values()].sort((a, b) => b.i + b.o - a.i - a.o).slice(0, 10); if (!rows.length) return null;
      const rh = 34, Lw = Math.min(190, W * 0.3), Rw = 130, mx = Math.max(...rows.map((r) => r.i + r.o)), x = lin(0, mx, Lw, W - Rw), svg = sv(W, rows.length * rh + 6);
      rows.forEach((r, k) => { const y = k * rh + rh / 2 + 2, g = S("g", { "data-hit": "" }); g.append(S("rect", { x: 0, y: y - rh / 2, width: W, height: rh, fill: "transparent" }), S("text", { x: 0, y: y + 4, class: "lab" }, clip(r.k, 24)), r.i ? S("rect", { x: Lw, y: y - 9, width: Math.max(3, x(r.i) - Lw), height: 8, rx: 3, fill: "var(--sev-low)" }) : null, r.o ? S("rect", { x: Lw, y: y + 1, width: Math.max(3, x(r.o) - Lw), height: 8, rx: 3, fill: "var(--sev-medium)" }) : null, S("text", { x: W, y: y + 4, "text-anchor": "end", class: "val" }, `${r.ni + r.no} · ${cmp(r.i + r.o)}`));
        g.addEventListener("pointermove", (e) => tipShow(e, r.k, [["Money in", `${inr(r.i)} (${r.ni})`], ["Money out", `${inr(r.o)} (${r.no})`]])); g.addEventListener("pointerleave", tipHide); svg.appendChild(g); });
      return svg;
    } });
  const head = el("div", {});
  const drawHead = () => head.replaceChildren(totals(pick()));
  cards.push({ draw: drawHead }, line, table, largest, bySender);
  host.append(f.node, el("div", { class: "card", style: "margin-bottom:var(--s5)" }, [head]), el("p", { class: "t-subhead c-3", style: "margin:0 0 var(--s4);max-width:90ch" }, "Money is not per person. It comes from bank and UPI text messages, so each amount belongs to the sender of the message (the bank) and, when the text names one, a payee or payer written in it. Neither is matched to the address book."), el("div", { class: "stack gap5" }, [line.node, table.node, largest.node, bySender.node]));
  requestAnimationFrame(() => cards.forEach((c) => c.draw()));
  return {};
}

// ---------------------------------------------------------------- OVERVIEW
function overview(host, app, facts, ds) {
  const meta = app.meta, src = meta.EvidenceSource ?? {}, isIphone = src.Kind === "iPhone", phone = facts.filter((f) => f.ModuleId?.startsWith("mobile."));
  const lab = (k, v) => el("div", {}, [el("small", {}, k), el("span", {}, v || "—")]);
  const dt = (f) => { for (const [k, v] of Object.entries(f.Fields ?? {})) if (/_utc$/.test(k) && v) { const t = Date.parse(v); if (!Number.isNaN(t)) return t; } return null; };
  // scored findings: the phone's own records plus the analyzers' hits and correlated findings
  const sevd = facts.filter((f) => f.Severity && (f.ModuleId?.startsWith("mobile.") || f.ModuleId === "analyzers.keywordhash" || f.SubArtifact === "Correlated Finding")), tiers = { critical: 0, high: 0, medium: 0, low: 0 }; sevd.forEach((f) => tiers[severityTier(f)]++);
  const nHigh = tiers.critical + tiers.high, fmtDay = (t) => new Date(t).toISOString().slice(0, 10);
  // header: name, type and OS, extraction chips, identity facts
  host.appendChild(el("section", { class: "dz-pane dz-card dev-hero" }, [el("div", { class: "dev-ic" }, ico("phone", 34)), el("div", { style: "min-width:0;flex:1" }, [el("div", { class: "flex gap3", style: "flex-wrap:wrap;align-items:center" }, [el("h2", { class: "dz-title" }, src.Model || (isIphone ? "iPhone" : "Android phone")), el("span", { class: "dz-pill" }, `${isIphone ? "iPhone" : "Android"}${src.OsVersion ? ` · ${src.OsVersion}` : ""}`), el("span", { class: "dz-pill" }, `${src.ExtractionType || "Logical"} extraction`)]),
    el("div", { class: "dev-ver" }, [lab("OS", src.OsVersion), lab(isIphone ? "UDID" : "Serial", src.Identifier), lab("Collected via", src.ConnectedVia), lab("Manufacturer", src.Manufacturer)])])]));
  // risk summary (seize verdict when the scan carries one, else the indicator check and the severity mix) beside the stat tiles
  const riskBody = el("div", {}, el("p", { class: "dz-empty" }, "Reading the verdict…")), counts0 = new Set(phone.map((f) => `${f.ModuleId}|${f.SubArtifact}`)), people = ds?.empty === false ? ds.PP?.length : 0;
  const tile = (v, k) => el("div", { class: "dz-tile" }, [el("div", { class: "v" }, fmt(v)), el("div", { class: "k" }, k)]);
  host.appendChild(el("div", { class: "dz-two", style: "margin-top:var(--s4)" }, [el("section", { class: "dz-pane dz-card", "aria-label": "Risk summary" }, [el("p", { class: "dz-sec" }, "Risk summary"), riskBody]),
    el("section", { class: "dz-pane dz-card", "aria-label": "Device summary" }, [el("p", { class: "dz-sec" }, "Device summary"), el("div", { class: "dz-tiles", style: "grid-template-columns:repeat(2,minmax(0,1fr))" }, [tile(phone.length, "records collected"), tile(nHigh, "High or Critical findings"), tile(counts0.size, "kinds of artifact"), people ? tile(people, "people in the address book") : tile(phone.filter((f) => f.SubArtifact === "Accounts").length, "accounts on the phone")])])]));
  const bullets = [];
  const paint = (V) => {
    const col = V ? (V.tier === "SEIZE" ? SEV.high : V.tier === "REVIEW" ? SEV.medium : SEV.low) : null, why = V ? V.reasons.map((r) => (typeof r === "string" ? r : r.text ?? r.reason ?? r.label ?? "")).filter(Boolean).slice(0, 6) : [];
    const head = V ? [el("div", { class: "flex gap3", style: "align-items:baseline;flex-wrap:wrap" }, [el("span", { class: "t-title3", style: "font-weight:680" }, V.word), el("span", { class: "dz-pill num" }, `score ${fmt(V.score)}`), V.confidence ? el("span", { class: "dz-pill" }, `${V.confidence} confidence`) : null]), el("div", { class: "dz-bar", style: "margin:var(--s3) 0" }, el("i", { style: `width:${Math.max(4, Math.min(100, V.score))}%;background:${col}` })), V.text ? el("p", { class: "t-subhead c-2", style: "margin:0 0 var(--s3)" }, V.text) : null]
      : [el("div", { class: "dz-bar", style: "margin:var(--s2) 0 var(--s3)" }, ["critical", "high", "medium", "low"].filter((k) => tiers[k]).map((k) => el("i", { style: `width:${(tiers[k] / (sevd.length || 1)) * 100}%;background:${SEV[k]}` })))];
    const mixed = ["critical", "high", "medium", "low"].filter((k) => tiers[k]).map((k) => `${fmt(tiers[k])} ${TIER_LABEL[k]}`).join(" · ");
    const chkTxt = indicatorCheck(app.footprint, facts), items = [...why, mixed ? `Findings on this phone: ${mixed}` : "No scored findings on this phone", chkTxt ? { clean: "No known spyware or stalkerware indicators matched", hit: `${fmt(chkTxt.hits.length)} known spyware indicator match(es)`, "not-run": "The spyware indicator check was not run" }[chkTxt.state] : null].filter(Boolean);
    riskBody.replaceChildren(...head, el("ul", { class: "dz-bullets" }, items.map((x) => el("li", {}, x))), ...(V?.caveat ? [el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 0" }, V.caveat)] : []));
  };
  paint(null);
  Promise.resolve(app.verdict?.()).then((vf) => { if (vf) paint(parseVerdict(vf)); }).catch(() => {});
  // top findings, newest scoring first by severity
  const top = sevd.filter((f) => TIER_RANK[severityTier(f)] >= 1).sort((a, b) => TIER_RANK[severityTier(b)] - TIER_RANK[severityTier(a)] || (dt(b) ?? 0) - (dt(a) ?? 0)).slice(0, 8), mod = new Map(app.modules.map((m) => [m.Id, m.DisplayName ?? m.Id]));
  const sect = (title, aside, body) => el("section", { class: "dz-pane dz-card", style: "margin-top:var(--s4)" }, [el("p", { class: "dz-sec" }, [title, aside ? el("small", {}, aside) : null]), body]);
  const rowOf = (f, cells) => el("tr", { class: "rw", tabindex: "0", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: [] }), onKeydown: (e) => { if (e.key === "Enter") app.openRecord(f, { title: f.SubArtifact, siblings: [] }); } }, cells);
  const gist = (f) => ct(String(f.Fields?.title ?? f.Fields?.matchedValue ?? f.Fields?.name ?? f.Fields?.app ?? f.Fields?.path ?? f.Fields?.address ?? f.SubArtifact)).slice(0, 90);
  if (top.length) host.appendChild(sect("Top findings", el("a", { href: "#/critical" }, "All High and Critical findings"), el("div", { class: "dz-scroll" }, el("table", { class: "dz-tbl" }, [el("thead", {}, el("tr", {}, ["Severity", "Finding", "Artifact", "Date"].map((h) => el("th", {}, h)))), el("tbody", {}, top.map((f) => rowOf(f, [el("td", { class: "c-w" }, sevPill(f)), el("td", {}, gist(f)), el("td", { class: "c-w" }, f.Fields?.sourceSubArtifact ?? f.SubArtifact), el("td", { class: "c-w" }, dt(f) == null ? "" : fmtDay(dt(f)))])))]))));
  // activity timeline with a range filter, anchored on the newest record (not on today)
  const stamps = phone.map(dt).filter((t) => t != null);
  if (stamps.length > 1) {
    const hi = Math.max(...stamps), RANGES = [["24h", "24 hours", 1], ["7d", "7 days", 7], ["30d", "30 days", 30], ["all", "All", 0]], box2 = el("div", {}); let rk = "all";
    const drawA = () => {
      const days = RANGES.find((r) => r[0] === rk)[2], from = days ? hi - days * 864e5 : Math.min(...stamps), set = stamps.filter((t) => t >= from), W = Math.max(480, (host.clientWidth || 900) - 72), H = 92, AX = 18;
      if (rk === "24h") { const b = new Array(24).fill(0); set.forEach((t) => b[Math.min(23, Math.floor((t - from) / 36e5))]++); var bins = b, unit = "hour"; } else { const n = Math.min(60, Math.max(1, Math.ceil((hi - from) / 864e5) + 1)), sp = (hi - from + 1) / n; const b = new Array(n).fill(0); set.forEach((t) => b[Math.min(n - 1, Math.floor((t - from) / sp))]++); var bins = b, unit = "bar"; }
      const mx = Math.max(1, ...bins), bw = W / bins.length, sp2 = rk === "24h" ? 36e5 : (hi - from + 1) / bins.length, ticks = [];
      // month labels where the month turns (hours every six in the 24 hour view), thinned so they never touch
      let lastKey = null, lastX = -99; bins.forEach((_, i) => { const d = new Date(toLocal(from + i * sp2)), key = rk === "24h" ? (d.getUTCHours() % 6 === 0 ? d.getUTCHours() : null) : (rk === "7d" ? d.getUTCDate() : d.getUTCMonth() * 100 + d.getUTCFullYear()); if (key == null || key === lastKey || i * bw - lastX < 52) return; lastKey = key; lastX = i * bw; ticks.push([i * bw, rk === "24h" ? `${pad(d.getUTCHours())}:00` : rk === "7d" || rk === "30d" ? `${d.getUTCDate()} ${MON[d.getUTCMonth()]}` : `${MON[d.getUTCMonth()]} '${String(d.getUTCFullYear()).slice(2)}`]); });
      const base = H - AX, svg = S("svg", { viewBox: `0 0 ${W} ${H}`, class: "dz-spark", style: `height:${H}px`, role: "img", "aria-label": `${fmt(set.length)} dated records in this range` }, [...bins.map((v, i) => S("rect", { class: "a", x: i * bw + 1, width: Math.max(1, bw - 2), y: base - (v / mx) * (base - 14), height: (v / mx) * (base - 14), rx: 2 })), S("line", { class: "ax", x1: 0, x2: W, y1: base + .5, y2: base + .5 }), S("text", { class: "tk", x: 0, y: 10 }, `Most in one ${rk === "24h" ? "hour" : "bar"}: ${fmt(mx)}`), ...ticks.flatMap(([x, t]) => [S("line", { class: "ax", x1: x + bw / 2, x2: x + bw / 2, y1: base, y2: base + 4 }), S("text", { class: "tk", x: x + bw / 2, y: H - 3, "text-anchor": "middle" }, t)])]);
      box2.replaceChildren(svg, el("p", { class: "t-footnote c-3", style: "margin:var(--s2) 0 0" }, `${fmt(set.length)} dated records, ${fmtDay(from)} to ${fmtDay(hi)} (ending at the newest record, not at today)`));
    };
    host.appendChild(sect("Activity timeline", null, el("div", {}, [el("div", { style: "margin-bottom:var(--s3)" }, seg(RANGES.map(([k, l]) => ({ key: k, label: l })), "all", (k) => { rk = k; drawA(); }, "Time range").node), box2]))); drawA();
  }
  // per-sub-artifact column maps: each table reads the fields that sub-artifact really has, and a section with no real rows is not drawn
  const day = (v) => { const t = Date.parse(v); return Number.isNaN(t) ? "" : fmtDay(t); }, put = (v) => (v == null || v === "" || v === "None" ? "" : ct(String(v)));
  const page = (mod, sub) => `#/m/${encodeURIComponent(mod)}/${encodeURIComponent(sub)}`;
  const table = (title, aside, cols, rows) => { if (rows.length) host.appendChild(sect(title, aside, el("div", { class: "dz-scroll" }, el("table", { class: "dz-tbl" }, [el("thead", {}, el("tr", {}, cols.map(([h]) => el("th", {}, h)))), el("tbody", {}, rows.map((f) => rowOf(f, cols.map(([, get, cls]) => el("td", { class: cls ?? "" }, get(f.Fields ?? {})))))) ])))); };
  const wifi = phone.filter((f) => f.SubArtifact === "iPhone Wi-Fi Networks" && put(f.Fields?.ssid)).sort((a, b) => String(b.Fields.last_connected_utc ?? "").localeCompare(String(a.Fields.last_connected_utc ?? "")));
  table("Saved Wi-Fi networks", wifi.length ? el("a", { href: page(wifi[0].ModuleId, wifi[0].SubArtifact) }, `Open all ${fmt(wifi.length)}`) : null,
    [["Network", (F) => put(F.ssid)], ["Security", (F) => put(F.security_type), "c-w"], ["Last connected", (F) => day(F.last_connected_utc), "c-w"], ["How it was added", (F) => put(F.connect_mode ?? F.how_it_was_added), "c-w"], ["Place", (F) => (F.gps_latitude && F.gps_longitude ? `${(+F.gps_latitude).toFixed(3)}, ${(+F.gps_longitude).toFixed(3)}` : ""), "c-w"]], wifi.slice(0, 8));
  const procs = phone.filter((f) => f.SubArtifact === "Process Activity" && f.Fields?.process_kind === "Third-party app").sort((a, b) => (b.Fields.network_activity === "Used network") - (a.Fields.network_activity === "Used network") || String(b.Fields.last_seen_utc ?? "").localeCompare(String(a.Fields.last_seen_utc ?? "")));
  table("Processes seen", procs.length ? el("a", { href: page(procs[0].ModuleId, procs[0].SubArtifact) }, `Third-party apps, ${fmt(procs.length)} of ${fmt(phone.filter((f) => f.SubArtifact === "Process Activity").length)}`) : null,
    [["App", (F) => put(F.process_name)], ["Network use", (F) => put(F.network_activity), "c-w"], ["Launches", (F) => put(F.launches), "c-n"], ["Last seen", (F) => day(F.last_seen_utc), "c-w"]], procs.slice(0, 8));
  if (people) host.appendChild(sect("People most in contact", el("a", { href: "#/calls" }, "Open Calls"), el("div", { class: "dz-scroll" }, el("table", { class: "dz-tbl" }, el("tbody", {}, [...ds.PP].map((p, i) => [p, i]).filter(([p]) => p.k !== "b").sort((a, b) => ds.ST[b[1]].n - ds.ST[a[1]].n).slice(0, 6).map(([p, i]) => el("tr", { class: "rw", tabindex: "0", onClick: () => openPerson(app, ds, i), onKeydown: (e) => { if (e.key === "Enter") openPerson(app, ds, i); } }, [el("td", {}, p.l), el("td", { class: "c-n" }, `${fmt(ds.ST[i].n)} calls and messages`)])))))));
  const chk = indicatorCheck(app.footprint, facts);
  if (chk) {
    const tone = { clean: ["clean", "check", "No known spyware or stalkerware indicators found"], hit: ["hit", "warn", `${fmt(chk.hits.length)} known-indicator match(es)`], "not-run": ["not-run", "warn", "Indicator check not run"] }[chk.state];
    host.appendChild(el("section", { class: `card ind-card ${tone[0]}`, style: "margin-top:var(--s5)" }, [el("div", { class: "hd" }, [el("span", { class: "ic" }, ico(tone[1], 18)), el("h3", { class: "t-title3", style: "margin:0" }, tone[2])]),
      chk.state === "not-run" ? el("p", { class: "t-subhead c-2" }, chk.summary.replace(/^Phone indicators: /, "")) : stats([[fmt(chk.indicators), "indicators checked"], [fmt(chk.fileCount), "indicator files"], [fmt(chk.factsChecked), "phone records compared"]]),
      ...chk.hits.slice(0, 10).map((f) => el("p", { class: "t-subhead mono", style: "margin:4px 0;word-break:break-all" }, `${f.Fields?.malwareName ?? "Indicator"} — ${f.Fields?.matchedValue ?? ""} (${f.Fields?.sourceSubArtifact ?? f.SubArtifact})`)),
      chk.files.length ? el("div", { class: "filters", style: "margin:var(--s3) 0 0" }, chk.files.map((x) => el("span", { class: "chip mono" }, `${x.name.replace(/\.stix2$/, "")} · ${fmt(x.total)}`))) : null,
      chk.state === "clean" ? el("p", { class: "t-footnote c-3", style: "margin-top:var(--s3)" }, "Offline Amnesty MVT indicator bundles (STIX 2.1) compared with this phone's apps, processes, URLs, domains, e-mail addresses and attachment hashes. A clean result means none of these known indicators appeared in what was collected; it is not proof the phone is uncompromised. Coverage per indicator type is in Scan Integrity.") : null]));
  }
  const dev = phone.find((f) => f.SubArtifact === "Device");
  if (dev) host.appendChild(el("section", { class: "card", style: "margin-top:var(--s5)" }, [el("div", { class: "card-head" }, el("h3", {}, "Device record")), el("dl", { class: "dl", style: "grid-template-columns:minmax(120px,220px) 1fr" }, Object.entries(dev.Fields ?? {}).filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, lbl(k)), el("dd", { class: /^[\w.+-]*[\d:/_-]{8,}[\w.]*$|^[0-9a-f]{12,}$/i.test(String(v)) ? "mono" : "", style: "text-align:left;word-break:break-all" }, ct(String(v)))]))]));
  const accts = phone.filter((f) => f.SubArtifact === "Accounts");
  if (accts.length) host.appendChild(el("section", { class: "card", style: "margin-top:var(--s5)" }, [el("div", { class: "card-head" }, el("h3", {}, `Accounts on the phone · ${accts.length}`)), el("div", {}, accts.map((a) => el("button", { type: "button", class: "row", style: "width:100%;text-align:left", onClick: () => app.openRecord(a, { title: a.Fields?.account_name ?? "Account", siblings: accts }) }, [el("span", { class: "grow" }, [el("div", { class: "title" }, a.Fields?.account_name ?? "—"), el("div", { class: "meta" }, a.Fields?.application ?? a.Fields?.account_type ?? "")]), a.Fields?.account_type && a.Fields?.application ? el("span", { class: "chip" }, a.Fields.account_type) : null])))]));
  const counts = new Map(); for (const f of phone) { const k = `${f.ModuleId}|${f.SubArtifact}`; counts.set(k, (counts.get(k) ?? 0) + 1); }
  host.appendChild(el("h2", { class: "t-title3", style: "margin:var(--s8) 0 var(--s3)" }, "What the extraction yielded"));
  host.appendChild(el("div", { class: "stage-grid" }, [...counts].filter(([k]) => !(dev && k.endsWith("|Device"))).sort((a, b) => b[1] - a[1]).map(([k, n]) => { const [mid, sub] = k.split("|"); return el("button", { type: "button", class: "card", style: "text-align:left", onClick: () => app.go(`#/m/${encodeURIComponent(mid)}/${encodeURIComponent(sub)}`) }, [el("div", { class: "v" }, fmt(n)), el("div", { class: "l" }, sub)]); })));
}

// the dataset every phone screen shares: people by saved name, local-time facets
const load = (app) => app.allFacts().then((facts) => { const ds = phoneDataset(facts); if (!ds.empty) { relocalize(ds); ds.PP.forEach((p) => { p.l = ct(p.l); }); } return { facts, ds }; });
const LEADS = { calls: ["Calls", "Who called, who was called, and for how long."], network: ["Call network", "Who this phone called, and on which channel."], money: ["Money in and out", "Bank and UPI texts, read as money in and money out."] };

/** One of Calls, Call network or Money in and out as its own screen (the sidebar lists them beside Device summary). */
export function mountTab(host, app, tab) {
  let alive = true, child = null;
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Reading the phone's records…"));
  load(app).then(({ ds }) => {
    if (!alive) return;
    clear(host);
    const body = el("div", {});
    host.append(el("div", { class: "page-head" }, el("div", {}, [el("h1", {}, LEADS[tab][0]), el("p", {}, LEADS[tab][1])])), body);
    if (ds.empty) { body.appendChild(emptyState("This phone has no calls or texts to draw.")); return; }
    child = tab === "calls" ? callsTab(body, app, ds) : tab === "network" ? networkTab(body, app, ds) : moneyTab(body, app, ds);
  }).catch((e) => { clear(host); host.appendChild(emptyState("This page could not be built.", String(e?.message ?? e))); });
  return { unmount() { alive = false; child?.unmount?.(); tipHide(); }, redraw() { child?.redraw?.(); } };
}

/** Device summary: the overview only. */
export function mount(host, app, opts = {}) {
  let alive = true;
  clear(host);
  host.appendChild(el("div", { class: "card empty" }, "Reading the phone's records…"));
  load(app).then(({ facts, ds }) => {
    if (!alive) return;
    clear(host);
    host.append(el("div", { class: "page-head" }, el("div", {}, [el("h1", {}, "Device summary"), el("p", {}, "The phone this report describes, read over USB. Logical extraction: what the phone's own interfaces return, with no deleted-data recovery and no app sandboxes.")])));
    overview(host, app, facts, ds);
  }).catch((e) => { clear(host); host.appendChild(emptyState("The device page could not be built.", String(e?.message ?? e))); });
  return { unmount() { alive = false; tipHide(); } };
}
