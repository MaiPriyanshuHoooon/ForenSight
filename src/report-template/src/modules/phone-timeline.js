// Person timeline: one person's chat (Messages / Calls / Both) with that person's calendar inside it; click a day to show only that day.
import { h, sv, K, Card, tip, openPerson, chCss, chName, chCssN, fD, fT, fDL, fDs, dur, MON } from "./phone-viz-kit.js";
import { DAYS } from "./phone-data.js";

const ENT = { PHONE_NUMBER: "Phone number", IN_AADHAAR: "Aadhaar", IN_UPI_ID: "UPI ID", EMAIL_ADDRESS: "Email", IMEI: "IMEI", PAYMENT_GATEWAY_LINK: "Payment link", TELEGRAM_HANDLE: "Telegram", REGEX: "Pattern" };
const ICO = {
  tel: "M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1.9.4 1.8.7 2.7a2 2 0 0 1-.5 2.1L8 9.8a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.7 2z",
  wa: "M21 11.5a8.4 8.4 0 0 1-12.4 7.4L3 20.5l1.7-5.4A8.5 8.5 0 1 1 21 11.5z", ft: "M2 8h12a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H2zM22 8l-6 4 6 4z", ig: "M7 3h10a4 4 0 0 1 4 4v10a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4V7a4 4 0 0 1 4-4zM12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z",
  sms: "M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM22 7l-10 6L2 7", in: "M17 7 7 17M7 8v9h9", out: "M7 17 17 7M8 7h9v9", miss: "M17 7 7 17M17 17V8M17 17H8",
  back: "m15 18-6-6 6-6", info: "M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 16v-4M12 8h.01",
};
const CHICO = { Phone: "tel", WhatsApp: "wa", Instagram: "ig", FaceTime: "ft", SMS: "sms" };
const ic = (k, cls = "") => sv("svg", { class: `ic ${cls}`, viewBox: "0 0 24 24", "aria-hidden": "true" }, sv("path", { d: ICO[k] ?? ICO.tel }));
const hash = (s) => { let x = 0; for (const c of String(s)) x = (x * 31 + c.charCodeAt(0)) >>> 0; return x; };
const ini = (n) => { const w = String(n).replace(/[^\p{L}\p{N} ]/gu, " ").trim().split(/\s+/).filter(Boolean); return ((w[0]?.[0] || "#") + (w.length > 1 ? w[w.length - 1][0] : "")).toUpperCase(); };
const av = (p, cls = "") => h("div", { class: `av c${hash(p.id) % 5} ${cls}`, "aria-hidden": "true" }, /\d{5}/.test(p.l) ? "#" : ini(p.l));

/** Body text with scanner hits marked; overlapping hits keep the first. */
function hl(body, hits) {
  const spans = [];
  for (const [v, t, sev] of hits || []) {
    let i = body.indexOf(v);
    while (i >= 0 && v) { spans.push([i, i + v.length, `${ENT[t] || t} hit (${sev})`]); i = body.indexOf(v, i + v.length); }
  }
  spans.sort((a, b) => a[0] - b[0]);
  const out = []; let at = 0;
  for (const [a, b, title] of spans) {
    if (a < at) continue;
    if (a > at) out.push(body.slice(at, a));
    out.push(h("mark", { class: "hit", title }, body.slice(a, b)));
    at = b;
  }
  if (at < body.length) out.push(body.slice(at));
  return out;
}

const S = { sel: null, pref: null, sort: "last", q: "", mode: "both", day: null };
const isMiss = (e) => !e.m && (e.d === 2 || (e.d === 1 && e.u === 0));
let card, F, root, ds;
const modeOk = (e) => S.mode === "both" || (S.mode === "sms" ? e.m : !e.m);
const evOf = (id) => ds.PEV[id].filter((e) => F.okE(e) && modeOk(e));

function peopleRows() {
  const q = S.q.toLowerCase();
  return ds.PP.map((p) => { const ev = ds.PEV[p.id].filter((e) => F.okE(e)); return { p, ev, n: ev.length, last: ev.length ? ev[ev.length - 1].t : 0 }; })
    .filter((r) => r.n && (!q || (r.p.l + r.p.raw).toLowerCase().includes(q))).sort((a, b) => (S.sort === "n" ? b.n - a.n : b.last - a.last));
}
function chIcons(r) {
  const c = {};
  r.ev.forEach((e) => { const k = chName(e.ch); c[k] = (c[k] || 0) + 1; });
  return h("div", { class: "chs" }, Object.entries(c).map(([k, v]) => h("span", { ...tip(k, [[k === "SMS" ? "Messages" : "Calls and messages", String(v)]]), style: `color:${chCssN(k)}` }, [ic(CHICO[k] ?? "tel"), String(v)])));
}
function drawList() {
  const a = peopleRows(), ls = root.querySelector(".ls");
  ls.replaceChildren(...(a.length ? a.map((r) => {
    const b = h("button", { type: "button", class: `row ${S.sel === r.p.id ? "sel" : ""}`, "data-ptip": r.p.id, onClick: () => { S.sel = S.pref = r.p.id; S.day = null; drawList(); drawDetail(true); } }, [
      av(r.p), h("div", { class: "grow" }, [h("div", { class: "nm" }, [r.p.l, r.p.saved ? null : [" ", h("span", { class: "badge vi" }, "not saved")]]), chIcons(r)]),
      h("div", { style: "text-align:right" }, [h("div", { class: "sub" }, fDs(r.last)), h("div", { class: "sub" }, `${r.n} events`)]),
    ]);
    return b;
  }) : [h("div", { class: "empty" }, "No one matches these filters.")]));
  const tot = ds.PP.filter((p) => ds.PEV[p.id].length).length, lc = root.querySelector(".lcount");
  lc.textContent = `${a.length} of ${tot} people`; lc.dataset.tip = JSON.stringify(["People", [["Shown", String(a.length)], ["With any calls or messages", String(tot)], ["", "The rest are hidden by the filters or the search"]]]);
}

function calendar(ev) {
  const cnt = new Map(), cs = new Map(), ms = new Map();
  ev.forEach((e) => { cnt.set(e.dn, (cnt.get(e.dn) || 0) + 1); const m = e.m ? ms : cs; m.set(e.dn, (m.get(e.dn) || 0) + 1); });
  if (!cnt.size) return null;
  const keys = [...cnt.keys()], mx = Math.max(...cnt.values()), d0 = Math.min(...keys), d1 = Math.max(...keys);
  const w0 = Math.floor((d0 + 3) / 7), w1 = Math.floor((d1 + 3) / 7), active = new Set(keys.map((k) => Math.floor((k + 3) / 7)));
  const cols = []; let lastMon = -1;
  for (let w = w0; w <= w1; w++) {
    if (!active.has(w)) { let e = w; while (e <= w1 && !active.has(e)) e++; if (e - w > 6) { cols.push(h("div", { class: "gap", title: `${e - w} quiet weeks` }, "⋯")); w = e - 1; continue; } }
    const ws = w * 7 - 3, x = new Date(ws * DAYS * 1000), mo = x.getUTCMonth(), lab = mo !== lastMon && x.getUTCDate() <= 7;
    if (lab) lastMon = mo;
    const cells = [];
    for (let i = 0; i < 7; i++) {
      const k = ws + i, n = cnt.get(k);
      if (k < d0 || k > d1) cells.push(h("i", { style: "visibility:hidden" }));
      else if (n) {
        const go = () => { S.day = S.day === k ? null : k; drawDetail(); };
        cells.push(h("i", { "data-n": "1", "data-d": k, tabindex: "0", role: "button", "aria-label": `${fDL(k)}: ${n}`, class: S.day === k ? "sel" : "", style: `opacity:${0.3 + 0.7 * Math.sqrt(n / mx)}`,
          "data-tt": card.tt(fDL(k), [["Calls", cs.get(k) || 0], ["Messages", ms.get(k) || 0], ["", "Click to show only this day"]]), onClick: go, onKeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } } }));
      } else cells.push(h("i", { "data-tt": card.tt(fDL(k), [["", "nothing"]]) }));
    }
    cols.push(h("div", { class: "wk" }, [h("div", { class: "mh" }, lab ? MON[mo] : ""), ...cells]));
  }
  return h("div", { class: "cal tlz", "aria-label": "Calendar of days with calls and messages" }, [h("div", { class: "wd" }, ["Mon", "", "Wed", "", "Fri", "", ""].map((d) => h("b", {}, d))), ...cols]);
}

function chat(ev) {
  const out = []; let last = -1;
  for (const e of ev) {
    if (e.dn !== last) { last = e.dn; out.push(h("div", { class: "dp" }, h("span", {}, fDL(e.dn)))); }
    const mine = e.d === 1, p = ds.PP[e.p];
    const a = mine ? null : h("span", { class: "mav", "data-pid": p.id, tabindex: "0", role: "button", "aria-label": `Details of ${p.l}` }, av(p, "s"));
    if (e.m) out.push(h("div", { class: `brow ${mine ? "out" : ""}` }, [a, h("div", { class: `bub ${mine ? "out" : "in"}` }, [...hl(e.b, e.h), h("time", {}, fT(e.t))])]));
    else {
      const miss = isMiss(e);
      out.push(h("div", { class: `brow ${mine ? "out" : ""}` }, [a, h("div", { class: `cb ${mine ? "out" : ""} ${miss ? "miss" : ""}`, style: miss ? "" : `color:${chCss(e.ch)}`, "data-tt": card.tt(`${chName(e.ch)} call`, [["With", p.l], ["Direction", miss ? "Missed" : e.d === 0 ? "Received" : "Made"], ["When", `${fD(e.t)} ${fT(e.t)}`], ["Talk time", e.u ? dur(e.u) : "none"]]) }, [
        h("span", {}, ic(e.d === 2 ? "miss" : e.d === 0 ? "in" : "out")),
        h("span", { style: `color:${miss ? "inherit" : "var(--color-text-primary)"}` }, [e.d === 2 ? "Missed call" : `${chName(e.ch)} call`, e.u ? [" · ", h("b", {}, dur(e.u))] : e.d === 1 ? " · no answer" : null]),
        h("time", {}, fT(e.t))])]));
    }
  }
  return out;
}

function drawDetail(open) {
  card.tips = [];
  const d = root.querySelector(".dtl"), p = ds.PP[S.sel];
  if (!p) { d.replaceChildren(h("div", { class: "empty" }, "Select a person.")); return; }
  const all = evOf(p.id), shown = S.day == null ? all : all.filter((e) => e.dn === S.day), calls = all.filter((e) => !e.m), sms = all.length - calls.length, mis = calls.filter((e) => e.d === 2).length;
  const cal = calendar(all);
  const body = chat(shown);
  d.replaceChildren(
    h("div", { class: "strip" }, [
      h("button", { type: "button", class: "chip sm back", "aria-label": "Back to people", onClick: () => root.querySelector(".panes").classList.remove("open") }, [ic("back"), " People"]),
      av(p, "s"), h("span", { class: "nm", "data-pid": p.id, tabindex: "0", role: "button" }, p.l), h("span", { class: `badge ${p.saved ? "cy" : "vi"}` }, p.saved ? "saved" : "not in contacts"),
      h("span", { class: "cnts", ...tip(p.l, [["Calls", String(calls.length)], ["Missed calls", String(mis)], ["Messages", String(sms)]]) }, [calls.length ? h("span", {}, [ic("tel"), String(calls.length)]) : null, sms ? h("span", {}, [ic("sms"), String(sms)]) : null, mis ? h("span", { class: "sub" }, `${mis} missed`) : null]),
      all.length ? h("span", { class: "rng", ...tip("First and last contact", [["First", `${fD(all[0].t)} ${fT(all[0].t)}`], ["Last", `${fD(all[all.length - 1].t)} ${fT(all[all.length - 1].t)}`]]) }, `${fDs(all[0].t)} → ${fDs(all[all.length - 1].t)}`) : null,
      h("span", { class: "push" }, [
        h("span", { class: "seg", role: "group", "aria-label": "Show" }, [["sms", "Messages"], ["call", "Calls"], ["both", "Both"]].map(([k, l]) => h("button", { type: "button", "aria-pressed": String(S.mode === k), "data-c": k, onClick: () => { S.mode = k; drawDetail(); } }, l))),
        h("button", { type: "button", class: "chip sm info", onClick: () => openPerson(p.id) }, [ic("info"), " Details"]),
      ]),
    ]),
    h("div", { class: "calband" }, [
      h("div", { class: "calhd" }, [h("span", { class: "lbl" }, "Calendar"), h("span", { class: "mut" }, "Click a day to show only that day."), S.day != null ? h("button", { type: "button", class: "chip sm on cday", onClick: () => { S.day = null; drawDetail(); } }, `${fDL(S.day)} ✕`) : null]),
      cal || h("div", { class: "empty", style: "padding:14px" }, "Nothing under these filters."),
    ]),
    h("div", { class: "scroll tl" }, h("div", { class: "tlz tlc", style: "padding:6px 0 12px" }, body.length ? body : h("div", { class: "empty" }, "Nothing to show."))),
  );
  const sc = d.querySelector(".tl"); sc.scrollTop = S.day == null ? sc.scrollHeight : 0;
  const c = d.querySelector(".cal"); if (c) c.scrollLeft = c.scrollWidth;
  if (open) root.querySelector(".panes").classList.add("open");
}

function draw() {
  if (S.pref != null && ds.PEV[S.pref].some((e) => F.okE(e))) S.sel = S.pref;
  else if (S.sel == null || !ds.PEV[S.sel].some((e) => F.okE(e))) { const a = peopleRows(); if (a.length) S.sel = a[0].p.id; }
  drawList(); drawDetail();
}

export function renderPhoneTimeline(container, dataset) {
  ds = dataset;
  container.replaceChildren(h("div", { class: "pv" }, [h("h1", { class: "text-[24px] font-semibold text-text-primary" }, "Person timeline"),
    h("p", { class: "sub1" }, "One person at a time: messages as bubbles, calls as pills, and that person's calendar above the stream. Received on the left, made on the right."), h("div", { id: "pv-tl" })]));
  card = Card(container.querySelector("#pv-tl"), { title: "Person timeline", sub: "Hover a name for details, click it to open the details panel. + and − scale the stream and the calendar.", mode: "dom", fill: true,
    flt: { date: 1, ch: [...ds.CH, "SMS"], sv: 1, dir: 1 }, onFilter: () => { S.day = null; draw(); }, onLayout: () => {} });
  F = card.F; root = card.zi;
  root.replaceChildren(h("div", { class: "panes" }, [
    h("section", { class: "pane lst", "aria-label": "People" }, [h("div", { class: "ph" }, [h("div", { class: "chips" }, [
      h("input", { type: "search", class: "q cor-input", placeholder: "Search name or number", "aria-label": "Search people", style: "flex:1", onInput: (e) => { S.q = e.target.value; drawList(); } }),
      h("select", { class: "so cor-input", "aria-label": "Sort", onChange: (e) => { S.sort = e.target.value; drawList(); } }, [h("option", { value: "last" }, "Latest contact"), h("option", { value: "n" }, "Most activity")])]),
      h("div", { class: "mut lcount", style: "font-size:12px" })]), h("div", { class: "scroll ls" })]),
    h("section", { class: "pane dtl", "aria-label": "Person timeline" }),
  ]));
  K.openTimeline = (id) => { select(id); if (location.hash !== "#phone-timeline") location.hash = "#phone-timeline"; };
  return {
    show() { if (S.pref == null) S.pref = ds.PP.map((p) => p.id).sort((a, b) => ds.ST[b].n - ds.ST[a].n)[0]; draw(); },
    card,
  };
}
export function select(id) {
  S.sel = S.pref = id; S.day = null; S.q = "";
  if (!root) return;
  const q = root.querySelector(".q"); if (q) q.value = "";
  if (F && !ds.PEV[id].some((e) => F.okE(e))) card.el.querySelector(".fr").click();
  draw();
}
