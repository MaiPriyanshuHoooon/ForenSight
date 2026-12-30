// Call Logs: who was called, when, and for how long. Shared helpers (dataset, filters, items drawer) are exported for Call Network.
import { loading } from "../shell/motion.js";
import { minOf, maxOf } from "../../modules/dom.js";
import { ct, el, clear, S, seg, pickChip, svgCard, vizCard, tipShow, tipHide, SERIES, fmt, emptyState } from "./evkit.js";
import { phoneDataset, relocalize } from "../../modules/phone-data.js";
import { toLocal } from "../../modules/correlation-ui.js";
import { landOn } from "../shell/kit.js";
import { openPerson as openSummary } from "./device.js";
import "./dossier.css";

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], WDN = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"], pad = (n) => String(n).padStart(2, "0");
export const DAYS = 86400, sum = (a) => a.reduce((s, x) => s + x, 0);
export const dur = (s) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${pad(Math.floor((s % 3600) / 60))}m` : s >= 60 ? `${Math.floor(s / 60)}m ${pad(s % 60)}s` : `${s}s`);
const ymd = (dn) => new Date(dn * DAYS * 1000).toISOString().slice(0, 10), dayOf = (s) => Math.round(Date.UTC(+s.slice(0, 4), +s.slice(5, 7) - 1, +s.slice(8, 10)) / DAYS / 1000);
const fD = (t) => ymd(Math.floor(toLocal(t * 1000) / 1000 / DAYS));
const mLab = (i) => `${MON[i % 12]} ${String(Math.floor(i / 12)).slice(2)}`;
const lin = (d0, d1, r0, r1) => (v) => r0 + ((v - d0) / (d1 - d0 || 1)) * (r1 - r0);
const sv = (w, h) => S("svg", { width: w, height: h, class: "ev-chart", role: "img" });
const nCalls = (n) => `${fmt(n)} call${n === 1 ? "" : "s"}`;

// the dataset every phone screen shares, with each call tied to its real artifact so a count can open its items
const CALL_SUBS = ["Call Log", "WhatsApp Calls"];
export function load(app) {
  return app.allFacts().then((facts) => {
    const ds = phoneDataset(facts);
    if (ds.empty) return ds;
    relocalize(ds); ds.PP.forEach((p) => { p.l = ct(p.l); });
    if (!ds.__linked) {
      ds.__linked = true;
      const rows = CALL_SUBS.flatMap((s) => facts.filter((f) => f.ModuleId?.startsWith("mobile.") && f.SubArtifact === s))
        .map((f) => ({ f, t: Math.floor(Date.parse(f.Fields?.timestamp_utc ?? "") / 1000) })).filter((x) => Number.isFinite(x.t) && (x.f.Fields?.counterpart ?? "").trim()).sort((a, b) => a.t - b.t);
      if (rows.length === ds.CALLS.length) ds.CALLS.forEach((e, i) => { e.f = rows[i].f; });
    }
    return ds;
  });
}

const callTitle = (f, name) => { const F = f.Fields ?? {}, d = String(F.direction ?? "").toLowerCase(); return `${d ? d[0].toUpperCase() + d.slice(1) : "Logged"} ${F.app && F.app !== "Phone" ? `${F.app} call` : "call"} with ${name || F.counterpart_name || F.counterpart || "unknown"}`; };

/** Opens a list of calls in the artifact drawer, newest first, with Previous and Next. */
export function openCalls(app, evs) {
  const list = evs.filter((e) => e.f).sort((a, b) => b.t - a.t).map((e) => e.f);
  if (list.length) app.openRecord(list[0], { siblings: list, title: (f) => callTitle(f) });
}

// ---------------------------------------------------------------- filters
export function filters(ds, onChange) {
  const chAll = [...ds.CH, "SMS"], days = ds.EV.map((e) => e.dn), lo = minOf(days), hi = maxOf(days);
  const F = { d0: null, d1: null, chs: new Set(chAll.map((_, i) => i)), sv: "all", dirs: new Set([0, 1, 2]) };
  const svOk = (p) => (F.sv === "all" ? true : F.sv === "s" ? p.saved : p.k !== "s" && p.k !== "b");
  F.okE = (e) => (F.d0 == null || e.dn >= F.d0) && (F.d1 == null || e.dn <= F.d1) && F.chs.has(e.ch) && F.dirs.has(e.d) && svOk(ds.PP[e.p]) && ds.PP[e.p].k !== "b";
  const ALL = { chs: [...F.chs], dirs: [...F.dirs] }, upd = () => onChange(F);
  const date = (label, v, key) => el("label", { class: "ev-date" }, [label, el("input", { type: "date", min: ymd(lo), max: ymd(hi), value: ymd(v), onChange: (e) => { F[key] = e.target.value ? dayOf(e.target.value) : null; upd(); } })]);
  const kids = [date("From", lo, "d0"), date("To", hi, "d1"),
    ...ds.CH.map((c) => pickChip(c, F.chs, chAll.indexOf(c), upd, null, ALL.chs)), pickChip("SMS", F.chs, ds.SMS, upd, null, ALL.chs),
    seg([{ key: "all", label: "All" }, { key: "s", label: "Saved" }, { key: "u", label: "Not in Contacts" }], "all", (k) => { F.sv = k; upd(); }, "Saved status").node,
    ...["Received", "Made", "Missed"].map((l, i) => pickChip(l, F.dirs, i, upd, null, ALL.dirs))];
  return { F, node: el("div", { class: "filters no-print", role: "group", "aria-label": "Filters", style: "margin-bottom:var(--s4)" }, kids), range: [lo, hi] };
}

export function pageHead(title, line) { const p = el("p", {}, line); return { node: el("div", { class: "page-head" }, el("div", {}, [el("h1", {}, title), p])), p }; }
export const tiles = (items) => el("div", { class: "int-tiles", style: "margin-bottom:var(--s4)" }, items.map(([v, k, fn]) => el(fn ? "button" : "div", { type: fn ? "button" : null, class: "card int-tile", style: fn ? "" : "cursor:default", onClick: fn }, [el("span", { class: "v num" }, String(v)), el("span", { class: "k" }, k)])));

// ---------------------------------------------------------------- person drawer rows
const chips = (s) => Object.entries(s.ch).sort((a, b) => b[1] - a[1]);
export function personRows(ds, id) {
  const p = ds.PP[id], s = ds.ST[id];
  return [["Contact", p.saved ? "Saved contact" : "Not in contacts"], ["Number", p.raw], ["Calls", `${s.ci} received · ${s.co} made · ${s.cm} missed`], ["Talk time", s.talk ? dur(s.talk) : "None"], ["Messages", `${s.mi} received · ${s.mo} sent`], ["First contact", fD(s.first)], ["Last contact", fD(s.last)], ["Channels", chips(s).map(([k, v]) => `${k} ${v}`).join(" · ")]].slice(0, 7);
}

/** A person's calls as items in the drawer; the person summary when the artifacts cannot be linked. */
export function openPerson(app, ds, id) {
  const p = ds.PP[id], evs = ds.PEV[id].filter((e) => !e.m && e.f);
  if (!evs.length) return openSummary(app, ds, id);
  const list = evs.sort((a, b) => b.t - a.t).map((e) => e.f), s = ds.ST[id];
  app.openRecord(list[0], { siblings: list, title: (f) => callTitle(f, p.l), subtitle: `Calls with ${p.l} · ${nCalls(list.length)}${s.talk ? ` · ${dur(s.talk)} talk time` : ""}` });
}

function agg(ds, F, pred) {
  const a = new Map();
  for (const e of ds.CALLS) {
    if (!F.okE(e) || (pred && !pred(e))) continue;
    let o = a.get(e.p); if (!o) a.set(e.p, (o = { p: e.p, n: 0, night: 0, talk: 0, long: 0, i: 0, o: 0, m: 0, last: 0 }));
    o.n++; if (e.hr < 6) o.night++; if (e.u > 0) { o.talk += e.u; o.long = Math.max(o.long, e.u); }
    if (e.d === 0) o.i++; else if (e.d === 1) o.o++; else o.m++; o.last = Math.max(o.last, e.t);
  }
  return [...a.values()];
}
const BK = [["under 30s", 1, 30], ["30s to 1m", 30, 60], ["1 to 2m", 60, 120], ["2 to 5m", 120, 300], ["5 to 10m", 300, 600], ["10 to 30m", 600, 1800], ["30m and over", 1800, 1e9]];

export function mount(host, app) {
  let alive = true, cards = [];
  clear(host);
  host.appendChild(loading("Loading call logs…"));
  load(app).then((ds) => {
    if (!alive) return;
    clear(host);
    if (ds.empty) { host.append(pageHead("Call Logs", "").node, emptyState("No calls or messages recorded.")); return; }
    if (!ds.CALLS.length) { host.append(pageHead("Call Logs", "").node, emptyState("No calls recorded.")); return; }
    const f = filters(ds, () => redraw()), F = f.F, top = [...ds.CALLS.filter(F.okE).reduce((m, e) => m.set(e.p, (m.get(e.p) || 0) + 1), new Map())].sort((a, b) => b[1] - a[1])[0], head = pageHead("Call Logs", top ? `Busiest contact: ${ds.PP[top[0]].l}, ${nCalls(top[1])}. Calls span ${fD(ds.CALLS[0].t)} to ${fD(ds.CALLS.at(-1).t)}.` : "");
    let metric = "n", all = false;
    const M = { night: ["Night Calls", (o) => o.night, (o) => nCalls(o.night)], n: ["Number of Calls", (o) => o.n, (o) => nCalls(o.n)], talk: ["Talk Time", (o) => o.talk, (o) => `${dur(o.talk)} · longest ${dur(o.long)}`] };
    const metricSeg = seg(Object.entries(M).map(([k, v]) => ({ key: k, label: v[0] })), metric, (k) => { metric = k; who.draw(); }, "Rank by");
    const tilesHost = el("div", {});
    const who = svgCard({ title: "Calls by Person", sub: "Amber: number not in contacts.", ctrl: [metricSeg.node], empty: "No calls match these filters.",
      draw(W) {
        const [, val, txt] = M[metric], a = agg(ds, F), ranked = a.filter((o) => val(o) > 0).sort((x, y) => val(y) - val(x) || y.n - x.n), rows = all ? ranked : ranked.slice(0, 12);
        if (!rows.length) return null;
        const rh = 32, L = Math.min(300, W * 0.34), Rr = Math.min(240, W * 0.3), mx = Math.max(...rows.map(val)), x = lin(0, mx * 1.05, L, W - Rr), svg = sv(W, rows.length * rh + 8);
        rows.forEach((o, k) => {
          const y = 4 + k * rh + rh / 2, p = ds.PP[o.p], g = S("g", { "data-hit": "", tabindex: "0", role: "button", "aria-label": `${p.l}: ${txt(o)}`, style: "cursor:pointer" });
          g.append(S("rect", { x: 0, y: y - rh / 2, width: W, height: rh, fill: "transparent" }), S("text", { x: 0, y: y + 4, class: "lab", fill: p.saved ? "var(--label-1)" : "var(--sev-medium)" }, p.l),
            S("rect", { x: L, y: y - 7, width: W - Rr - L, height: 14, rx: 5, fill: "var(--fill-2)" }), S("rect", { x: L, y: y - 7, width: Math.max(3, x(val(o)) - L), height: 14, rx: 5, fill: p.saved ? "var(--tint)" : "var(--sev-medium)" }), S("text", { x: W, y: y + 4, "text-anchor": "end", class: "val" }, txt(o)));
          g.addEventListener("pointermove", (e) => tipShow(e, p.l, personRows(ds, o.p))); g.addEventListener("pointerleave", tipHide); g.addEventListener("click", () => openPerson(app, ds, o.p)); g.addEventListener("keydown", (e) => e.key === "Enter" && openPerson(app, ds, o.p));
          svg.appendChild(g);
        });
        if (ranked.length > 12) { const more = el("button", { type: "button", class: "btn", style: "margin-top:var(--s3)", onClick: () => { all = !all; who.draw(); } }, all ? "Show Top 12" : `Show All ${fmt(ranked.length)} People`); queueMicrotask(() => who.body.appendChild(more)); }
        return svg;
      } });
    const heat = svgCard({ title: "Calls by Day and Hour", sub: "Night hours: 00:00 to 05:59.", empty: "No calls match these filters.",
      draw(W) {
        const g = Array.from({ length: 7 }, () => new Array(24).fill(0)); let n = 0;
        for (const e of ds.CALLS) { if (!F.okE(e)) continue; g[e.wd][e.hr]++; n++; }
        if (!n) return null;
        const mx = Math.max(1, ...g.flat()), L = 44, T = 22, cw = (W - L - 4) / 24, ch = Math.min(34, Math.max(22, cw * 0.9)), H = T + 7 * ch + 44, svg = sv(W, H);
        svg.append(S("rect", { x: L, y: 2, width: cw * 6, height: 6, rx: 3, fill: "var(--sev-medium)", opacity: 0.8 }), S("text", { x: L + cw * 3, y: 19, "text-anchor": "middle", fill: "var(--sev-medium)" }, "night"));
        for (let j = 0; j < 24; j += 3) svg.appendChild(S("text", { x: L + j * cw + cw / 2, y: H - 26, "text-anchor": "middle" }, pad(j)));
        svg.appendChild(S("text", { x: L + (W - L) / 2, y: H - 6, "text-anchor": "middle", class: "lab" }, "Hour of Day"));
        g.forEach((r, i) => { svg.appendChild(S("text", { x: 0, y: T + i * ch + ch / 2 + 4, class: "lab" }, WDN[i])); r.forEach((v, j) => { const c = S("rect", { x: L + j * cw + 1, y: T + i * ch + 1, width: cw - 2, height: ch - 2, rx: 3, fill: v ? "var(--tint)" : "var(--fill-2)", opacity: v ? 0.18 + 0.82 * Math.sqrt(v / mx) : 1, "data-hit": "", style: v ? "cursor:pointer" : "" }); c.addEventListener("pointermove", (e) => tipShow(e, `${WDN[i]} ${pad(j)}:00 to ${pad(j)}:59`, [["Calls", v]])); c.addEventListener("pointerleave", tipHide); if (v) c.addEventListener("click", () => openCalls(app, ds.CALLS.filter((e) => F.okE(e) && e.wd === i && e.hr === j))); svg.appendChild(c); }); });
        return svg;
      } });
    const night = svgCard({ title: "Night Calls by Month", empty: "No night calls match these filters.",
      draw(W) {
        const ev = ds.CALLS.filter((e) => F.okE(e) && e.hr < 6);
        if (!ev.length) return null;
        const tot = new Map(); ev.forEach((e) => tot.set(e.p, (tot.get(e.p) || 0) + 1));
        const top = [...tot].sort((a, b) => b[1] - a[1]).slice(0, 6).map((x) => x[0]), ti = new Map(top.map((p, i) => [p, i])), mis = ev.map((e) => e.mi), m0 = minOf(mis), nm = maxOf(mis) - m0 + 1;
        const B = Array.from({ length: nm }, () => new Array(7).fill(0)); ev.forEach((e) => { B[e.mi - m0][ti.has(e.p) ? ti.get(e.p) : 6]++; });
        const hh = 340, L = 48, Bm = 108, T = 10, mx = Math.max(...B.map(sum)), x = lin(0, nm, L, W - 4), y = lin(0, mx * 1.05, hh - Bm, T), bw = Math.max(3, (W - L - 4) / nm - 3), svg = sv(W, hh), col = (i) => (i < 6 ? `var(${SERIES[i]})` : "var(--label-4)");
        for (let k = 0; k <= 4; k++) { const v = Math.round((mx * 1.05 * k) / 4); svg.append(S("line", { class: "grd", x1: L, x2: W, y1: y(v), y2: y(v), stroke: "var(--hairline)" }), S("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, v)); }
        B.forEach((r, k) => { let acc = 0; const rows = r.map((v, i) => (v ? [i < 6 ? ds.PP[top[i]].l : "Everyone else", v] : null)).filter(Boolean); const g = S("g", { "data-hit": "", style: "cursor:pointer" }); g.append(S("rect", { x: x(k), y: T, width: bw, height: hh - Bm - T, fill: "transparent" }));
          r.forEach((v, i) => { if (!v) return; const y0 = y(acc), y1 = y(acc + v); acc += v; g.appendChild(S("rect", { x: x(k), y: y1, width: bw, height: Math.max(1, y0 - y1 - 1), rx: 1.5, fill: col(i) })); });
          g.addEventListener("pointermove", (e) => tipShow(e, mLab(m0 + k), [...rows, ["Night calls", sum(r)]])); g.addEventListener("pointerleave", tipHide); g.addEventListener("click", () => openCalls(app, ev.filter((e) => e.mi === m0 + k))); svg.appendChild(g); });
        for (let k = 0; k < nm; k += Math.ceil(nm / (W / 58))) svg.appendChild(S("text", { x: x(k) + bw / 2, y: hh - Bm + 16, "text-anchor": "middle" }, mLab(m0 + k)));
        svg.append(S("text", { x: L + (W - L) / 2, y: hh - Bm + 36, "text-anchor": "middle", class: "lab" }, "Month"), S("text", { transform: `translate(12 ${(T + hh - Bm) / 2}) rotate(-90)`, "text-anchor": "middle", class: "lab" }, "Night Calls"));
        [...top, null].forEach((p, i) => { const cw = (W - L) / 4, lx = L + (i % 4) * cw, ly = hh - 34 + Math.floor(i / 4) * 18; svg.append(S("rect", { x: lx, y: ly, width: 10, height: 10, rx: 3, fill: col(i) }), S("text", { x: lx + 15, y: ly + 9 }, p == null ? "Everyone else" : ds.PP[p].l)); });
        return svg;
      } });
    const dist = svgCard({ title: "Call Duration", sub: "Blue: saved contact. Amber: not in contacts.", empty: "No connected calls match these filters.",
      draw(W) {
        const ev = ds.CALLS.filter((e) => F.okE(e) && e.u > 0), b = BK.map(() => ({ s: 0, u: 0, talk: 0 }));
        ev.forEach((e) => { const i = BK.findIndex((k) => e.u >= k[1] && e.u < k[2]); b[i][ds.PP[e.p].saved ? "s" : "u"]++; b[i].talk += e.u; });
        if (!ev.length) return null;
        const hh = 280, L = 48, Bm = 46, T = 14, mx = Math.max(...b.map((k) => k.s + k.u)), x = lin(0, BK.length, L, W - 4), y = lin(0, mx * 1.1, hh - Bm, T), bw = (W - L - 4) / BK.length - 10, svg = sv(W, hh);
        b.forEach((k, i) => { const X = x(i) + 5, g = S("g", { "data-hit": "", style: k.s + k.u ? "cursor:pointer" : "" }); g.append(S("rect", { x: X, y: T, width: bw, height: hh - Bm - T, fill: "transparent" }));
          if (k.s) g.appendChild(S("rect", { x: X, y: y(k.s), width: bw, height: y(0) - y(k.s), rx: 3, fill: "var(--tint)" })); if (k.u) g.appendChild(S("rect", { x: X, y: y(k.s + k.u), width: bw, height: y(k.s) - y(k.s + k.u), rx: 3, fill: "var(--sev-medium)" }));
          g.append(S("text", { x: X + bw / 2, y: y(k.s + k.u) - 4, "text-anchor": "middle", class: "val" }, k.s + k.u || ""), S("text", { x: X + bw / 2, y: hh - 26, "text-anchor": "middle", class: "lab" }, BK[i][0]), S("text", { x: X + bw / 2, y: hh - 10, "text-anchor": "middle" }, k.talk ? dur(k.talk) : ""));
          g.addEventListener("pointermove", (e) => tipShow(e, BK[i][0], [["Saved", k.s], ["Not in contacts", k.u], ["Talk time", k.talk ? dur(k.talk) : ""]])); g.addEventListener("pointerleave", tipHide); if (k.s + k.u) g.addEventListener("click", () => openCalls(app, ev.filter((e) => e.u >= BK[i][1] && e.u < BK[i][2]))); svg.appendChild(g); });
        svg.appendChild(S("text", { transform: `translate(12 ${(T + hh - Bm) / 2}) rotate(-90)`, "text-anchor": "middle", class: "lab" }, "Calls"));
        return svg;
      } });
    const unsaved = vizCard({ title: "Numbers Not in Contacts" });
    unsaved.draw = () => {
      const a = agg(ds, F, (e) => ds.PP[e.p].k === "u").sort((x, y) => y.n - x.n || y.talk - x.talk);
      clear(unsaved.body);
      if (!a.length) { unsaved.body.appendChild(el("p", { class: "t-subhead c-3", style: "padding:var(--s4)" }, "No calls from numbers outside the contacts match these filters.")); return; }
      const night = a.some((o) => o.night), mx = a[0].n, open = (o) => openPerson(app, ds, o.p), th = (t) => el("th", {}, t);
      unsaved.body.appendChild(el("table", { class: "ev-tb" }, [el("thead", {}, el("tr", {}, ["Number", "Calls", "", "Received", "Made", "Missed", "Talk Time", ...(night ? ["Night Calls"] : []), "Last Call"].map(th))),
        el("tbody", {}, a.slice(0, all2 ? a.length : 10).map((o) => el("tr", { class: "click", tabindex: "0", onClick: () => open(o), onKeydown: (e) => e.key === "Enter" && open(o) }, [el("td", { class: "num" }, ds.PP[o.p].l), el("td", {}, el("b", { class: "num" }, String(o.n))), el("td", { style: "width:16%" }, el("i", { class: "ev-mbar", style: `width:${Math.max(4, (o.n / mx) * 100)}%` })), el("td", { class: "num" }, String(o.i)), el("td", { class: "num" }, String(o.o)), el("td", { class: "num" }, String(o.m)), el("td", { class: "num" }, o.talk ? dur(o.talk) : "—"), ...(night ? [el("td", { class: "num" }, String(o.night || "—"))] : []), el("td", { class: "num" }, fD(o.last))])))]));
      if (a.length > 10) unsaved.body.appendChild(el("button", { type: "button", class: "btn", style: "margin-top:var(--s3)", onClick: () => { all2 = !all2; unsaved.draw(); } }, all2 ? "Show Top 10" : `Show All ${fmt(a.length)} Numbers`));
    };
    let all2 = false;
    cards = [who, heat, night, dist, unsaved];
    const land = (c) => () => landOn(c.node);
    function redraw() {
      const ev = ds.CALLS.filter(F.okE), ppl = new Set(ev.map((e) => e.p)), ns = ev.filter((e) => ds.PP[e.p].k === "u"), ni = ev.filter((e) => e.hr < 6), talk = sum(ev.map((e) => e.u));
      tilesHost.replaceChildren(tiles([[fmt(ev.length), "Calls", () => openCalls(app, ev)], [fmt(ppl.size), ppl.size === 1 ? "Person" : "People", land(who)], [fmt(ns.length), "Calls From Unsaved Numbers", () => openCalls(app, ns)], [fmt(ni.length), "Night Calls", () => openCalls(app, ni)], [dur(talk), "Talk Time", land(dist)]]));
      cards.forEach((c) => c.draw());
    }
    host.append(head.node, f.node, tilesHost, el("div", { class: "stack gap5" }, [who.node, heat.node, night.node, dist.node, unsaved.node]));
    requestAnimationFrame(redraw);
  }).catch((e) => { clear(host); host.appendChild(emptyState("Unable to load this page.", String(e?.message ?? e))); });
  return { unmount() { alive = false; tipHide(); }, redraw() { cards.forEach((c) => c.draw()); } };
}
