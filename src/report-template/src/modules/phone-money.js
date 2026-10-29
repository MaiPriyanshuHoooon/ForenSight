// Money in and out: bank and UPI text messages. Money belongs to the SENDER of the message (and a payee written in it), not to a person in the address book.
import { h, sv, svg, Card, redrawAll, empty, stats, legend, lin, sum, clip, fD, mLab, inr, inrS, cmp } from "./phone-viz-kit.js";
import { showTip, hideTip } from "./correlation-ui.js";

let ds, TX, SRC, FL, M0, NM;
const set = [];
const tot = (l) => sum(l.map((x) => x.a));
function bounds() { const mi = TX.map((x) => x.mi); M0 = Math.min(...mi); NM = Math.max(...mi) - M0 + 1; }
const pick = (F) => { bounds(); return TX.filter(F.okT); };
const none = (zi) => empty(zi, "No transactions match these filters.");
let SEP = 0;
function monthly(l) {
  const a = new Array(NM).fill(0), n = new Array(NM).fill(0);
  l.forEach((x) => { a[x.mi - M0] += x.a; n[x.mi - M0]++; });
  return { a, n };
}
function totals(l) {
  const i = l.filter((x) => x.k === "i"), o = l.filter((x) => x.k === "o");
  const box = (lbl, val, cls, sub) => h("div", {}, [h("span", { class: "lbl" }, lbl), h("b", { class: cls }, val), h("span", { class: "mut" }, sub)]);
  const ts = l.map((x) => x.t);
  return h("div", { class: "stats" }, [box("Money out", inr(tot(o)), "o", `${o.length} transactions`), box("Money in", inr(tot(i)), "i", `${i.length} transactions`), box("Net", inrS(tot(i) - tot(o)), "", "in minus out"),
    box("Transactions", String(l.length), "", l.length ? `${fD(Math.min(...ts))} to ${fD(Math.max(...ts))}` : "")]);
}
function crosshair(host, xs, y0, y1, fn) {
  const s = host.querySelector("svg"), g = sv("line", { y1: y0, y2: y1, class: "ax", style: "display:none;pointer-events:none" });
  s.appendChild(g);
  s.addEventListener("mousemove", (ev) => {
    const r = s.getBoundingClientRect(), x = (ev.clientX - r.left) * (s.viewBox.baseVal.width / r.width);
    let b = 0, bd = 1e9; xs.forEach((v, i) => { const d = Math.abs(v - x); if (d < bd) { bd = d; b = i; } });
    g.setAttribute("x1", xs[b]); g.setAttribute("x2", xs[b]); g.style.display = "";
    const [title, rows] = fn(b); showTip(ev, title, rows); ev.stopPropagation();
  });
  s.addEventListener("mouseleave", () => { g.style.display = "none"; hideTip(); });
}
const smooth = (pts) => { let d = `M${pts[0][0].toFixed(1)} ${pts[0][1].toFixed(1)}`; for (let i = 1; i < pts.length; i++) { const a = pts[i - 1], b = pts[i], mx = (a[0] + b[0]) / 2; d += `C${mx.toFixed(1)} ${a[1].toFixed(1)} ${mx.toFixed(1)} ${b[1].toFixed(1)} ${b[0].toFixed(1)} ${b[1].toFixed(1)}`; } return d; };

function line(root) {
  const seg = h("span", { class: "seg", role: "group", "aria-label": "Scale" }, [["0", "Same scale"], ["1", "Out on its own scale"]].map(([k, l]) => h("button", { type: "button", "data-s": k, "aria-pressed": String(k === "0"), onClick: (e) => { SEP = +k; seg.querySelectorAll("button").forEach((x) => x.setAttribute("aria-pressed", String(x === e.currentTarget))); c.draw(); } }, l)));
  const c = Card(root, { title: "Money in and out, by month", sub: "Read from bank and UPI messages. Use the toggle to give money out its own scale.", mode: "svg", flt: FL,
    ctrl: [seg, legend([["var(--color-success-emerald)", "Money in"], ["var(--color-warning-amber)", "Money out"]])],
    foot: "Credits are loosely read: IPO and refund notices can be counted as money in.",
    draw: (zi, F, cc) => {
      const l = pick(F); cc.head.replaceChildren(totals(l)); if (!l.length) return none(zi);
      const MO = monthly(l.filter((x) => x.k === "o")), MI = monthly(l.filter((x) => x.k === "i")), w = cc.W(), hh = 320, L = 54, R = 104, T = 12, B = 26, x = lin(0, NM - 1, L, w - R), mx = Math.max(1, ...MO.a, ...MI.a), y = lin(0, mx * 1.08, hh - B, T), kids = [];
      for (let k = 0; k <= 4; k++) { const v = (mx * 1.08 * k) / 4; kids.push(sv("line", { class: "grd", x1: L, x2: w - R, y1: y(v), y2: y(v) }), sv("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end", class: "mono" }, cmp(v))); }
      for (let i = 0; i < NM; i += Math.ceil(NM / (w / 60))) kids.push(sv("text", { x: x(i), y: hh - 6, "text-anchor": "middle", class: "mono" }, mLab(M0 + i)));
      const pi = MI.a.map((v, i) => [x(i), y(v)]), omx = Math.max(1, ...MO.a) * 1.15, yo = SEP ? lin(0, omx, hh - B, T) : y, po = MO.a.map((v, i) => [x(i), yo(v)]);
      if (SEP) for (let k = 0; k <= 4; k++) kids.push(sv("text", { x: w - R + 34, y: yo((omx * k) / 4) + 4, class: "mono", style: "fill:var(--color-warning-amber)" }, cmp((omx * k) / 4)));
      kids.push(sv("path", { d: smooth(pi), class: "nf si", "stroke-width": 2.5 }), sv("path", { d: smooth(po), class: "nf so", "stroke-width": 2.5 }));
      pi.forEach((p) => kids.push(sv("circle", { cx: p[0], cy: p[1], r: 3.5, class: "fi" })));
      po.forEach((p) => kids.push(sv("circle", { cx: p[0], cy: p[1], r: 3.5, class: "fo" })));
      kids.push(sv("text", { x: w - R + 8, y: pi[pi.length - 1][1] + 4, class: "lab", style: "fill:var(--color-success-emerald)" }, "in"), sv("text", { x: w - R + 8, y: po[po.length - 1][1] + 4, class: "lab", style: "fill:var(--color-warning-amber)" }, "out"));
      zi.replaceChildren(svg(w, hh, kids));
      crosshair(zi, pi.map((p) => p[0]), T, hh - B, (i) => [mLab(M0 + i), [["Money in", `${inr(MI.a[i])} (${MI.n[i]})`], ["Money out", `${inr(MO.a[i])} (${MO.n[i]})`]]]);
    } });
  set.push(c);
}
const table = (heads, rows, foot) => h("div", { class: "tscroll" }, h("table", { class: "tb" }, [h("thead", {}, h("tr", {}, heads.map((t) => h("th", {}, t)))), h("tbody", {}, rows), foot ? h("tfoot", {}, foot) : null]));

function byMonth(root) {
  const c = Card(root, { title: "Month by month", sub: "Totals and counts per calendar month.", mode: "svg", flt: FL, draw: (zi, F, cc) => {
    const l = pick(F); cc.head.replaceChildren(); if (!l.length) return none(zi);
    const li = l.filter((x) => x.k === "i"), lo = l.filter((x) => x.k === "o"), MO = monthly(lo), MI = monthly(li), rows = [];
    for (let i = NM - 1; i >= 0; i--) if (MI.n[i] || MO.n[i]) rows.push(h("tr", {}, [h("td", {}, mLab(M0 + i)), h("td", { class: "i" }, inr(MI.a[i])), h("td", { class: "mut" }, String(MI.n[i])), h("td", { class: "o" }, inr(MO.a[i])), h("td", { class: "mut" }, String(MO.n[i])), h("td", {}, inrS(MI.a[i] - MO.a[i]))]));
    zi.replaceChildren(table(["Month", "Money in", "No.", "Money out", "No.", "Net"], rows,
      h("tr", {}, [h("td", {}, h("b", {}, "Total")), h("td", { class: "i" }, h("b", {}, inr(tot(li)))), h("td", { class: "mut" }, String(li.length)), h("td", { class: "o" }, h("b", {}, inr(tot(lo)))), h("td", { class: "mut" }, String(lo.length)), h("td", {}, h("b", {}, inrS(tot(li) - tot(lo))))])));
  } });
  set.push(c);
}
function largest(root) {
  const c = Card(root, { title: "Largest transactions", sub: 'The ten biggest amounts. "From the message" is the name written in the text, not an address-book match.', mode: "svg", flt: FL, draw: (zi, F, cc) => {
    const l = pick(F).sort((a, b) => b.a - a.a).slice(0, 10); cc.head.replaceChildren(); if (!l.length) return none(zi);
    zi.replaceChildren(table(["Date", "Direction", "Amount", "Sender of the message", "From the message"], l.map((x) => h("tr", {}, [h("td", { class: "mono" }, fD(x.t)), h("td", { class: x.k }, x.k === "i" ? "Money in" : "Money out"), h("td", {}, h("b", {}, inr(x.a))), h("td", { class: "mono" }, x.b), h("td", {}, x.p ? x.p : h("span", { class: "mut" }, "not named"))]))));
  } });
  set.push(c);
}
function groupBars(root, title, sub, keyf, label) {
  const c = Card(root, { title, sub, mode: "svg", flt: FL, draw: (zi, F, cc) => {
    const l = pick(F).filter((x) => keyf(x)), m = new Map();
    l.forEach((x) => { const k = keyf(x); let o = m.get(k); if (!o) { o = { k, i: 0, o: 0, ni: 0, no: 0 }; m.set(k, o); } if (x.k === "i") { o.i += x.a; o.ni++; } else { o.o += x.a; o.no++; } });
    const rows = [...m.values()].sort((a, b) => b.i + b.o - a.i - a.o).slice(0, 10);
    cc.head.replaceChildren(stats([[m.size, label], [l.length, "transactions"]])); if (!rows.length) return none(zi);
    const w = cc.W(), rh = 34, Lw = Math.min(190, w * 0.3), Rw = 130, hh = rows.length * rh + 6, mx = Math.max(...rows.map((r) => r.i + r.o)), x = lin(0, mx, Lw, w - Rw), kids = [];
    rows.forEach((r, k) => {
      const y = k * rh + rh / 2 + 2, xi = x(r.i) - Lw, xo = x(r.o) - Lw;
      kids.push(sv("g", { "data-tt": cc.tt(r.k, [["Money in", `${inr(r.i)} (${r.ni})`], ["Money out", `${inr(r.o)} (${r.no})`]]) }, [
        sv("rect", { x: 0, y: y - rh / 2, width: w, height: rh, fill: "transparent" }), sv("text", { x: 0, y: y + 4, class: "lab" }, clip(r.k, Math.floor(Lw / 7.4))),
        r.i ? sv("rect", { x: Lw, y: y - 9, width: Math.max(3, xi), height: 8, rx: 3, fill: "var(--color-success-emerald)" }) : null,
        r.o ? sv("rect", { x: Lw, y: y + 1, width: Math.max(3, xo), height: 8, rx: 3, fill: "var(--color-warning-amber)" }) : null,
        sv("text", { x: w, y: y + 4, "text-anchor": "end", class: "mono", style: "fill:var(--color-text-primary)" }, `${r.ni + r.no} · ${cmp(r.i + r.o)}`)]));
    });
    zi.replaceChildren(svg(w, hh, kids), legend([["var(--color-success-emerald)", "Money in"], ["var(--color-warning-amber)", "Money out"]]));
  } });
  set.push(c);
}

export function renderPhoneMoney(container, dataset) {
  ds = dataset; TX = ds.TX; set.length = 0;
  container.replaceChildren(h("div", { class: "pv" }, [h("h1", { class: "text-[24px] font-semibold text-text-primary" }, "Money in and out"),
    h("p", { class: "sub1" }, ["Money is not per person. It comes from bank and UPI text messages, so each amount belongs to the ", h("b", {}, "sender of the message"), " (the bank) and, when the text names one, a payee or payer written in it. Neither is matched to the address book."]), h("div", { id: "pv-mo" })]));
  const r = container.querySelector("#pv-mo");
  if (!TX.length) { r.appendChild(h("div", { class: "empty" }, "No bank or UPI messages were found on this phone.")); return { show() {}, cards: set }; }
  SRC = [...new Set(TX.map((x) => x.b))].sort();
  const dn = TX.map((x) => x.dn);
  FL = { date: 1, mdir: 1, src: SRC, amt: 1, d0: Math.min(...dn), d1: Math.max(...dn) };
  bounds();
  line(r); byMonth(r); largest(r);
  const g = h("div", { class: "cgrid" }); r.appendChild(g);
  groupBars(g, "By sender of the message", "Which bank or UPI sender the text came from (the short sender id on the SMS).", (x) => x.b, "senders");
  groupBars(g, "By name written in the message", "Payee or payer as parsed from the text, top ten. Read by pattern, so some are missed or misread.", (x) => x.p, "names");
  return { show() { redrawAll(set); }, cards: set };
}
