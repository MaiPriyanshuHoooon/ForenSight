// Calls module: three ranked bar cards plus an hour-by-weekday heatmap, night calls by person over time, talk-time distribution and top unsaved numbers.
// Calls only; alphanumeric senders left out. Every card has its own filters.
import { h, sv, svg, Card, redrawAll, empty, stats, legend, tip, lin, sum, clip, dur, N, pad, fD, mLab, WDN } from "./phone-viz-kit.js";

const SER = ["--color-accent-cyan", "--color-secondary-violet", "--color-warning-amber", "--color-success-emerald", "--color-low-slate", "--color-glow-blue-light"];
let ds;
const set = [];
const FL = () => ({ date: 1, ch: ds.CH, sv: 1, dir: 1, nob: 1 });

function agg(F, pred) {
  const a = new Map();
  for (const e of ds.CALLS) {
    if (!F.okE(e) || (pred && !pred(e))) continue;
    let o = a.get(e.p);
    if (!o) { o = { p: e.p, n: 0, night: 0, talk: 0, long: 0, c: 0, i: 0, o: 0, m: 0, last: 0 }; a.set(e.p, o); }
    o.n++;
    if (e.hr < 6) o.night++;
    if (e.u > 0) { o.c++; o.talk += e.u; o.long = Math.max(o.long, e.u); }
    if (e.d === 0) o.i++; else if (e.d === 1) o.o++; else o.m++;
    o.last = Math.max(o.last, e.t);
  }
  return [...a.values()];
}
const none = (zi) => empty(zi, "No calls match these filters.");
const LEG = () => legend([["var(--color-accent-cyan)", "Saved contact"], ["var(--color-warning-amber)", "Number not in the address book"]]);
const head = (c, a, b) => c.head.replaceChildren(stats([[a[0], a[1], a[2]], ...(b ? [[b[0], b[1]]] : [])]));

function hbar(zi, c, rows, val, txt, mark) {
  if (!rows.length) return none(zi);
  const w = c.W(), rh = 32, L = Math.min(230, w * 0.34), Rr = Math.min(210, w * 0.34), T = 4, hh = T + rows.length * rh + 4, mx = Math.max(...rows.map(val)), x = lin(0, mx * 1.05, L, w - Rr);
  const kids = rows.map((o, k) => {
    const y = T + k * rh + rh / 2, p = ds.PP[o.p];
    return sv("g", { class: "hb", "data-pid": p.id, tabindex: "0", role: "button", "aria-label": `${p.l}: ${txt(o)}` }, [
      sv("rect", { x: 0, y: y - rh / 2, width: w, height: rh, fill: "transparent" }),
      sv("text", { x: 0, y: y + 4, class: "lab", style: p.saved ? null : "fill:var(--color-warning-amber)" }, clip(p.l, Math.floor(L / 7.4))),
      sv("rect", { x: L, y: y - 8, width: w - Rr - L, height: 16, rx: 4, fill: "var(--color-border-rest)", opacity: 0.5 }),
      sv("rect", { class: "bm1", x: L, y: y - 8, width: Math.max(3, x(val(o)) - L), height: 16, rx: 4, fill: p.saved ? "var(--color-accent-cyan)" : "var(--color-warning-amber)" }),
      mark ? sv("rect", { x: x(mark(o)) - 5, y: y - 5, width: 10, height: 10, transform: `rotate(45 ${x(mark(o))} ${y})`, fill: "var(--color-bg-base)", stroke: "var(--color-text-primary)", "stroke-width": 2 }) : null,
      sv("text", { x: w, y: y + 4, "text-anchor": "end", class: "mono", style: "fill:var(--color-text-primary)" }, txt(o)),
    ]);
  });
  zi.replaceChildren(svg(w, hh, kids));
}
function bars(root, title, sub, sort, val, txt, headF, mark) {
  const c = Card(root, { title, sub, mode: "svg", flt: FL(), draw: (zi, F, cc) => {
    const a = agg(F), rows = a.filter((o) => sort(o) > 0).sort((x, y) => sort(y) - sort(x) || y.n - x.n).slice(0, 12);
    headF(cc, a); hbar(zi, cc, rows, val, txt, mark); zi.appendChild(LEG());
  } });
  set.push(c);
}

function heat(root) {
  const c = Card(root, { title: "When calls happen", sub: "Calls by weekday and hour of day (local time). The violet strip marks the night hours, 00:00 to 05:59.", mode: "svg", flt: FL(), draw: (zi, F, cc) => {
    const g = Array.from({ length: 7 }, () => new Array(24).fill(0)); let n = 0;
    for (const e of ds.CALLS) { if (!F.okE(e)) continue; g[e.wd][e.hr]++; n++; }
    const mx = Math.max(1, ...g.flat()); let best = [0, 0];
    g.forEach((r, i) => r.forEach((v, j) => { if (v > g[best[0]][best[1]]) best = [i, j]; }));
    cc.head.replaceChildren(stats([[N(n), "calls"], ...(n ? [[`${WDN[best[0]]} ${pad(best[1])}:00`, `busiest hour (${g[best[0]][best[1]]} calls)`]] : [])]));
    if (!n) return none(zi);
    const w = cc.W(), L = 44, T = 22, cw = (w - L - 4) / 24, chh = Math.min(34, Math.max(22, cw * 0.9)), hh = T + 7 * chh + 22;
    const kids = [sv("rect", { x: L, y: 2, width: cw * 6, height: 6, rx: 3, fill: "var(--color-secondary-violet)", opacity: 0.8 }), sv("text", { x: L + cw * 3, y: 19, "text-anchor": "middle", style: "fill:var(--color-secondary-violet)" }, "night")];
    for (let j = 0; j < 24; j += 3) kids.push(sv("text", { x: L + j * cw + cw / 2, y: hh - 6, "text-anchor": "middle", class: "mono tick" }, pad(j)));
    g.forEach((r, i) => {
      kids.push(sv("text", { x: 0, y: T + i * chh + chh / 2 + 4, class: "lab" }, WDN[i]));
      r.forEach((v, j) => kids.push(sv("rect", { x: L + j * cw + 1, y: T + i * chh + 1, width: cw - 2, height: chh - 2, rx: 3, fill: v ? "var(--color-accent-cyan)" : "var(--color-low-slate)", opacity: v ? 0.18 + 0.82 * Math.sqrt(v / mx) : 0.12,
        "data-tt": cc.tt(`${WDN[i]} ${pad(j)}:00 to ${pad(j)}:59`, [["Calls", v]]) })));
    });
    zi.replaceChildren(svg(w, hh, kids), h("div", { class: "leg", style: "margin-top:4px" }, [h("span", {}, "Fewer"),
      h("span", { style: "display:inline-flex;gap:2px;align-items:center" }, [0.2, 0.4, 0.6, 0.8, 1].map((o) => h("i", { style: `width:16px;height:10px;border-radius:2px;background:var(--color-accent-cyan);opacity:${o}` }))), h("span", {}, "More calls")]));
  } });
  set.push(c);
}

function nightTime(root) {
  const c = Card(root, { title: "Night calls by person, month by month", sub: "Calls between 00:00 and 05:59. The six people with the most night calls get a colour; everyone else is grey.", mode: "svg", flt: FL(), draw: (zi, F, cc) => {
    const ev = ds.CALLS.filter((e) => F.okE(e) && e.hr < 6);
    cc.head.replaceChildren(stats([[ev.length, "night calls", "v"], [new Set(ev.map((e) => e.p)).size, "people"]]));
    if (!ev.length) return none(zi);
    const tot = new Map(); ev.forEach((e) => tot.set(e.p, (tot.get(e.p) || 0) + 1));
    const top = [...tot].sort((a, b) => b[1] - a[1]).slice(0, 6).map((x) => x[0]), ti = new Map(top.map((p, i) => [p, i]));
    const mis = ev.map((e) => e.mi), m0 = Math.min(...mis), m1 = Math.max(...mis), nm = m1 - m0 + 1, B = Array.from({ length: nm }, () => new Array(7).fill(0));
    ev.forEach((e) => { B[e.mi - m0][ti.has(e.p) ? ti.get(e.p) : 6]++; });
    const w = cc.W(), hh = 280, L = 34, Bm = 26, T = 10, mx = Math.max(...B.map(sum)), x = lin(0, nm, L, w - 4), y = lin(0, mx * 1.05, hh - Bm, T), bw = Math.max(3, (w - L - 4) / nm - 3);
    const colr = (i) => (i < 6 ? `var(${SER[i]})` : "var(--color-text-muted)"), kids = [];
    for (let k = 0; k <= 4; k++) { const v = Math.round((mx * 1.05 * k) / 4); kids.push(sv("line", { class: "grd", x1: L, x2: w, y1: y(v), y2: y(v) }), sv("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end", class: "mono tick" }, v)); }
    B.forEach((r, k) => {
      let acc = 0;
      const rows = r.map((v, i) => (v ? [i < 6 ? ds.PP[top[i]].l : "Everyone else", v] : null)).filter(Boolean);
      const g = sv("g", { "data-tt": cc.tt(mLab(m0 + k), [...rows, ["Night calls", sum(r)]]) }, [sv("rect", { x: x(k), y: T, width: bw, height: hh - Bm - T, fill: "transparent" })]);
      r.forEach((v, i) => { if (!v) return; const y0 = y(acc), y1 = y(acc + v); acc += v; g.appendChild(sv("rect", { x: x(k), y: y1, width: bw, height: Math.max(1, y0 - y1 - 1), rx: 1.5, fill: colr(i), class: "nb" })); });
      kids.push(g);
    });
    for (let k = 0; k < nm; k += Math.ceil(nm / (w / 58))) kids.push(sv("text", { x: x(k) + bw / 2, y: hh - 8, "text-anchor": "middle", class: "mono tick" }, mLab(m0 + k)));
    zi.replaceChildren(svg(w, hh, kids), h("div", { class: "leg", style: "margin-top:6px" }, [...top.map((p, i) => h("span", { "data-pid": p, tabindex: "0", role: "button", class: "lg" }, [h("i", { class: "dot", style: `background:${colr(i)}` }), clip(ds.PP[p].l, 22), " ", h("b", {}, String(tot.get(p)))])),
      ((n) => h("span", tip("Everyone else", [["Night calls", String(n)], ["People", String(tot.size - top.length)]]), [h("i", { class: "dot", style: "background:var(--color-text-muted)" }), "Everyone else ", h("b", {}, String(n))]))(ev.length - sum(top.map((p) => tot.get(p))))]));
  } });
  set.push(c);
}

const BK = [["under 30s", 1, 30], ["30s to 1m", 30, 60], ["1 to 2m", 60, 120], ["2 to 5m", 120, 300], ["5 to 10m", 300, 600], ["10 to 30m", 600, 1800], ["30m and over", 1800, 1e9]];
function talkDist(root) {
  const c = Card(root, { title: "How long calls last", sub: "Connected calls by length. Cyan: saved contacts. Amber: numbers not in the address book.", mode: "svg", flt: FL(), draw: (zi, F, cc) => {
    const ev = ds.CALLS.filter((e) => F.okE(e) && e.u > 0), b = BK.map(() => ({ s: 0, u: 0, talk: 0 }));
    ev.forEach((e) => { const i = BK.findIndex((k) => e.u >= k[1] && e.u < k[2]); b[i][ds.PP[e.p].saved ? "s" : "u"]++; b[i].talk += e.u; });
    const tt = sum(ev.map((e) => e.u)), md = ev.length ? ev.map((e) => e.u).sort((a, bb) => a - bb)[Math.floor(ev.length / 2)] : 0;
    cc.head.replaceChildren(stats([[N(ev.length), "connected calls"], [tt ? dur(tt) : "0s", "talk time"], [md ? dur(md) : "-", "typical call"]]));
    if (!ev.length) return none(zi);
    const w = cc.W(), hh = 280, L = 34, Bm = 46, T = 14, mx = Math.max(...b.map((k) => k.s + k.u)), x = lin(0, BK.length, L, w - 4), y = lin(0, mx * 1.1, hh - Bm, T), bw = (w - L - 4) / BK.length - 10, kids = [];
    for (let k = 0; k <= 4; k++) { const v = Math.round((mx * 1.1 * k) / 4); kids.push(sv("line", { class: "grd", x1: L, x2: w, y1: y(v), y2: y(v) }), sv("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end", class: "mono tick" }, v)); }
    b.forEach((k, i) => {
      const X = x(i) + 5, g = sv("g", { "data-tt": cc.tt(BK[i][0], [["Saved", k.s], ["Not saved", k.u], ["Talk time", k.talk ? dur(k.talk) : ""]]) }, [sv("rect", { x: X, y: T, width: bw, height: hh - Bm - T, fill: "transparent" })]);
      if (k.s) g.appendChild(sv("rect", { x: X, y: y(k.s), width: bw, height: y(0) - y(k.s), rx: 3, fill: "var(--color-accent-cyan)" }));
      if (k.u) g.appendChild(sv("rect", { x: X, y: y(k.s + k.u), width: bw, height: y(k.s) - y(k.s + k.u), rx: 3, fill: "var(--color-warning-amber)" }));
      g.append(sv("text", { x: X + bw / 2, y: y(k.s + k.u) - 4, "text-anchor": "middle", class: "mono", style: "fill:var(--color-text-primary)" }, k.s + k.u || ""),
        sv("text", { x: X + bw / 2, y: hh - 28, "text-anchor": "middle", class: "lab", style: "font-size:11.5px" }, BK[i][0]), sv("text", { x: X + bw / 2, y: hh - 12, "text-anchor": "middle", class: "mono" }, k.talk ? dur(k.talk) : ""));
      kids.push(g);
    });
    zi.replaceChildren(svg(w, hh, kids), LEG());
  } });
  set.push(c);
}

function topUnsaved(root) {
  const c = Card(root, { title: "Top numbers not in the address book", sub: "The unsaved numbers with the most calls. Hover a number for details, click it to open the panel.", mode: "svg", flt: { date: 1, ch: ds.CH, dir: 1, nob: 1 }, draw: (zi, F, cc) => {
    const a = agg(F, (e) => ds.PP[e.p].k === "u").sort((x, y) => y.n - x.n || y.talk - x.talk), rows = a.slice(0, 10);
    cc.head.replaceChildren(stats([[a.length, "numbers not in the address book", "o"], [sum(a.map((o) => o.n)), "calls with them"]]));
    if (!rows.length) return none(zi);
    const mx = rows[0].n;
    zi.replaceChildren(h("table", { class: "tb" }, [
      h("thead", {}, h("tr", {}, ["Number", "Calls", "", "In / out / missed", "Talk time", "Night", "Last call"].map((t) => h("th", {}, t)))),
      h("tbody", {}, rows.map((o) => h("tr", { "data-pid": o.p, tabindex: "0", role: "button" }, [h("td", { class: "mono" }, ds.PP[o.p].l), h("td", {}, h("b", {}, String(o.n))), h("td", { style: "width:22%" }, h("i", { class: "mbar", style: `width:${Math.max(4, (o.n / mx) * 100)}%` })),
        h("td", {}, `${o.i} / ${o.o} / ${o.m}`), h("td", {}, o.talk ? dur(o.talk) : "none"), h("td", {}, o.night ? String(o.night) : ""), h("td", { class: "mono" }, fD(o.last))]))),
    ]), h("p", { class: "note" }, `Showing ${rows.length} of ${a.length}.`));
  } });
  set.push(c);
}

export function renderPhoneCalls(container, dataset) {
  ds = dataset; set.length = 0;
  container.replaceChildren(h("div", { class: "pv" }, [h("h1", { class: "text-[24px] font-semibold text-text-primary" }, "Calls: night, count and talk time"), h("p", { class: "sub1" }, "Calls only; alphanumeric senders left out. Each card has its own filters."), h("div", { id: "pv-ca" })]));
  const r = container.querySelector("#pv-ca");
  bars(r, "Who talked at night", "Calls between 00:00 and 05:59, per person.", (o) => o.night, (o) => o.night, (o) => `${o.night} night call${o.night === 1 ? "" : "s"}`, (c, a) => head(c, [sum(a.map((o) => o.night)), "night calls", "v"], [a.filter((o) => o.night).length, "people"]));
  bars(r, "Who talked how many times", "Calls per person (all channels, made, received and missed).", (o) => o.n, (o) => o.n, (o) => `${o.n} calls`, (c, a) => head(c, [sum(a.map((o) => o.n)), "calls"], [a.length, "people"]));
  bars(r, "Longest talk time", "Total talk time per person; the diamond is the longest single call.", (o) => o.talk, (o) => o.talk, (o) => `${dur(o.talk)} · longest ${dur(o.long)}`, (c, a) => head(c, [dur(sum(a.map((o) => o.talk))), "talk time"], [sum(a.map((o) => o.c)), "connected calls"]), (o) => o.long);
  heat(r);
  const g = h("div", { class: "cgrid" }); r.appendChild(g);
  nightTime(g); talkDist(g); topUnsaved(r);
  return { show() { redrawAll(set); }, cards: set };
}
