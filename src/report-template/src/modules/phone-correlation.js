// Phone additions to the existing Correlation page: when no rule linked anything, three key visuals beside the verdict line
// (night calls, money in and out, unsaved numbers by talk time). The verdict, coverage and findings stay in correlation.js.
import { h, sv, svg, Card, useDataset, redrawAll, empty, stats, crosshair, lin, sum, dur, pad, mLab, inr, cmp } from "./phone-viz-kit.js";
import { phoneDataset } from "./phone-data.js";
import { onViewLifecycle } from "./view-lifecycle.js";

const link = (href, text) => h("a", { href, class: "chip sm", style: "text-decoration:none" }, text);

export function mountPhoneCorrelation(container, facts) {
  const ds = phoneDataset(facts);
  if (ds.empty) return;
  useDataset(ds);
  const host = h("div", { class: "pv" }, [h("p", { class: "lbl", style: "margin:4px 0 8px" }, "No linked findings. Three things worth a look instead"), h("div", { class: "cgrid3" })]);
  container.appendChild(host);
  const g = host.lastChild, set = [];
  const none = (zi) => empty(zi, "Nothing in this date range.");

  set.push(Card(g, { title: "Night calls", sub: "Calls by hour of day; night hours in violet.", mode: "svg", flt: { date: 1, ch: ds.CH, nob: 1 }, foot: link("#phone-calls", "Open the Calls page"), draw: (zi, F, c) => {
    const hrs = new Array(24).fill(0); let n = 0;
    for (const e of ds.CALLS) { if (!F.okE(e)) continue; hrs[e.hr]++; if (e.hr < 6) n++; }
    c.head.replaceChildren(stats([[n, "night calls", "v"]]));
    const mx = Math.max(1, ...hrs); if (!hrs.some(Boolean)) return none(zi);
    const w = c.W(), hh = 90, bw = w / 24, kids = [];
    hrs.forEach((v, k) => { const bh = Math.max(1, Math.sqrt(v / mx) * (hh - 16)); kids.push(sv("rect", { x: k * bw + 1, y: hh - 14 - bh, width: bw - 2, height: bh, rx: 2, class: k < 6 ? "fv" : "fc", opacity: k < 6 ? 1 : 0.45, "data-tt": c.tt(`${pad(k)}:00 to ${pad(k)}:59`, [["Calls", v]]) })); });
    kids.push(sv("text", { x: 0, y: hh - 1, class: "mono tick" }, "00"), sv("text", { x: w / 2, y: hh - 1, "text-anchor": "middle", class: "mono tick" }, "12"), sv("text", { x: w, y: hh - 1, "text-anchor": "end", class: "mono tick" }, "24"));
    zi.replaceChildren(svg(w, hh, kids));
  } }));

  if (ds.TX.length) {
    const dn = ds.TX.map((x) => x.dn);
    set.push(Card(g, { title: "Money in and out", sub: "Bank and UPI messages, by month (each line on its own scale).", mode: "svg", flt: { date: 1, mdir: 1, d0: Math.min(...dn), d1: Math.max(...dn) }, foot: link("#phone-money", "Open Money in and out"), draw: (zi, F, c) => {
      const l = ds.TX.filter(F.okT), i = l.filter((x) => x.k === "i"), o = l.filter((x) => x.k === "o");
      c.head.replaceChildren(stats([[inr(sum(o.map((x) => x.a))), "out", "o"], [cmp(sum(i.map((x) => x.a))), "in", "i"]]));
      if (!l.length) return none(zi);
      const mi = ds.TX.map((x) => x.mi), M0 = Math.min(...mi), NM = Math.max(...mi) - M0 + 1;
      const mo = (a) => { const r = new Array(NM).fill(0); a.forEach((x) => { r[x.mi - M0] += x.a; }); return r; };
      const MI = mo(i), MO = mo(o), w = c.W(), hh = 90, x = lin(0, NM - 1, 2, w - 2), y = lin(0, Math.max(1, ...MI), hh - 14, 4), yo = lin(0, Math.max(1, ...MO), hh - 14, 4);
      const P = (a, f) => a.map((v, k) => `${k ? "L" : "M"}${x(k).toFixed(1)} ${f(v).toFixed(1)}`).join("");
      zi.replaceChildren(svg(w, hh, [sv("path", { d: P(MI, y), class: "nf si", "stroke-width": 2 }), sv("path", { d: P(MO, yo), class: "nf so", "stroke-width": 2 }),
        sv("text", { x: 0, y: hh - 1, class: "mono" }, mLab(M0)), sv("text", { x: w, y: hh - 1, "text-anchor": "end", class: "mono" }, mLab(M0 + NM - 1))]));
      crosshair(zi, MI.map((_, k) => x(k)), 4, hh - 14, (k) => [mLab(M0 + k), [["Money in", inr(MI[k])], ["Money out", inr(MO[k])]]]);
    } }));
  }

  set.push(Card(g, { title: "Unsaved numbers, longest talk", sub: "Numbers not in the address book with the most talk time.", mode: "svg", flt: { date: 1, ch: ds.CH, nob: 1 }, foot: link("#phone-calls", "Open the Calls page"), draw: (zi, F, c) => {
    const m = new Map();
    for (const e of ds.CALLS) { if (!F.okE(e) || ds.PP[e.p].k !== "u" || e.u <= 0) continue; m.set(e.p, (m.get(e.p) || 0) + e.u); }
    const rk = [...m].sort((a, b) => b[1] - a[1]).slice(0, 5);
    c.head.replaceChildren(stats([[new Set(ds.CALLS.filter((e) => F.okE(e) && ds.PP[e.p].k === "u").map((e) => e.p)).size, "numbers not in the address book", "o"]]));
    if (!rk.length) return none(zi);
    const w = c.W(), mt = rk[0][1];
    zi.replaceChildren(svg(w, rk.length * 20 + 6, rk.map(([p, t], k) => { const yy = k * 20 + 8; return sv("g", { "data-pid": p, tabindex: "0", role: "button", "aria-label": ds.PP[p].l }, [
      sv("rect", { x: 0, y: yy - 8, width: w, height: 20, fill: "transparent" }), sv("rect", { x: 0, y: yy - 4, width: Math.max(4, ((w - 80) * t) / mt), height: 9, rx: 4, class: "fo", opacity: 0.85 }), sv("text", { x: w, y: yy + 4, "text-anchor": "end", class: "mono" }, dur(t))]); })));
  } }));

  onViewLifecycle(host, { enter: () => requestAnimationFrame(() => redrawAll(set)) });
}
