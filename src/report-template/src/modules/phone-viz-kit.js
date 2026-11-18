// Shared kit for the phone visualisation cards: the correlation graph's interaction model on every card
// (zoom in/out/reset + full screen, person tooltip and drawer, per-card filters). DOM built with el()/sv(), never markup strings.
import { pick } from "../next/shell/pick.js";
import { el, clear, onDisplayTimezoneChange } from "./dom.js";
import { toLocal, showTip, hideTip, expandButton, onPinch } from "./correlation-ui.js";
import { openDrawer, closeDrawer, expandInDialog, closeExpanded } from "./correlation-drawer.js";
import { readThemeColors, onThemeChange } from "./theme.js";
import { DAYS, relocalize } from "./phone-data.js";

export const K = { ds: null };
export const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
export const WDN = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
export const pad = (n) => String(n).padStart(2, "0");
export const N = (n) => n.toLocaleString("en-IN");
export const sum = (a) => a.reduce((s, x) => s + x, 0);
export const clip = (s, n) => (String(s).length > n ? `${String(s).slice(0, n - 1)}…` : String(s));
export const lin = (d0, d1, r0, r1) => (v) => r0 + ((v - d0) / (d1 - d0 || 1)) * (r1 - r0);
export const dur = (s) => (s >= 3600 ? `${Math.floor(s / 3600)}h ${pad(Math.floor((s % 3600) / 60))}m` : s >= 60 ? `${Math.floor(s / 60)}m ${pad(s % 60)}s` : `${s}s`);
export const inr = (n) => `₹${Math.round(Math.abs(n)).toLocaleString("en-IN")}`;
export const inrS = (n) => (n < 0 ? "−" : "") + inr(n);
export const cmp = (n) => { const a = Math.abs(n); return `${n < 0 ? "−" : ""}₹${a >= 1e5 ? `${(a / 1e5).toFixed(a >= 1e6 ? 0 : 1)}L` : a >= 1e3 ? `${Math.round(a / 1e3)}k` : Math.round(a)}`; };

// ---- time in the display zone -------------------------------------------------------------------
const loc = (t) => Math.floor(toLocal(t * 1000) / 1000);
export const ymd = (d) => new Date(d * DAYS * 1000).toISOString().slice(0, 10);
export const dayOfYmd = (s) => Math.round(Date.UTC(+s.slice(0, 4), +s.slice(5, 7) - 1, +s.slice(8, 10)) / DAYS / 1000);
export const fD = (t) => ymd(Math.floor(loc(t) / DAYS));
export const fT = (t) => new Date(loc(t) * 1000).toISOString().slice(11, 16);
export const fDL = (d) => { const x = new Date(d * DAYS * 1000); return `${WDN[(d + 3) % 7]} ${x.getUTCDate()} ${MON[x.getUTCMonth()]} ${x.getUTCFullYear()}`; };
export const fDs = (t) => { const x = new Date(loc(t) * 1000); return `${x.getUTCDate()} ${MON[x.getUTCMonth()]} '${String(x.getUTCFullYear()).slice(2)}`; };
export const mLab = (i) => `${MON[i % 12]} ${String(Math.floor(i / 12)).slice(2)}`;

// ---- channels and colours ---------------------------------------------------------------------
const CHVAR = { Phone: "--color-accent-cyan", WhatsApp: "--color-success-emerald", Instagram: "--color-warning-amber", FaceTime: "--color-glow-blue-light", SMS: "--color-secondary-violet" };
const EXTRA = ["--color-high-rose", "--color-low-slate", "--color-glow-blue"];
export const chName = (i) => (i === K.ds.SMS ? "SMS" : K.ds.CH[i]);
export const chVar = (name) => CHVAR[name] ?? EXTRA[Math.abs([...name].reduce((h, c) => h * 31 + c.charCodeAt(0), 0)) % EXTRA.length];
export const chCss = (i) => `var(${chVar(chName(i))})`;
export const chCssN = (name) => `var(${chVar(name)})`;
export const chCanvas = (i) => getComputedStyle(document.documentElement).getPropertyValue(chVar(chName(i))).trim();
export const theme = () => readThemeColors();

// ---- element builders ------------------------------------------------------------------------
/** el() with nested child arrays flattened. */
export const h = (tag, attrs = {}, kids = []) => el(tag, attrs, [].concat(kids).flat(Infinity));
const NS = "http://www.w3.org/2000/svg";
/** SVG element; string children become text nodes. */
export function sv(tag, attrs = {}, kids = []) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) { if (v == null || v === false) continue; if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2).toLowerCase(), v); else if (!k.startsWith("on")) n.setAttribute(k, String(v)); }
  for (const c of [].concat(kids)) if (c != null && c !== false) n.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
  return n;
}
export const svg = (w, hh, kids) => sv("svg", { class: "ch", viewBox: `0 0 ${w} ${hh}`, width: w, height: hh, role: "img" }, kids);
export const empty = (zi, msg) => zi.replaceChildren(h("div", { class: "empty" }, msg));
/** Hover details for any element: data-tip carries [title, rows]; the Card's mousemove shows it. */
export const tip = (title, rows) => ({ "data-tip": JSON.stringify([title, rows]) });
const statTip = (v, label, rows) => tip(label[0].toUpperCase() + label.slice(1), rows || [[label, String(v)], ["", "Counted under this card's filters"]]);
export const stats = (items) => h("div", { class: "stats inl" }, items.flatMap(([v, label, cls, rows]) => [h("b", { class: cls || "", ...statTip(v, label, rows) }, String(v)), h("span", { class: "mut", ...statTip(v, label, rows) }, label)]));
export const legend = (items) => h("div", { class: "leg", style: "margin-top:6px" }, items.map(([col, label, extra]) => h("span", extra != null ? tip(label, [["Count", String(extra)]]) : {}, [h("i", { class: "dot", style: `background:${col}` }), label, extra != null ? [" ", h("b", {}, String(extra))] : null])));
/** Hover anywhere on a chart: a vertical guide snaps to the nearest x and shows fn(index) = [title, rows]. */
export function crosshair(host, xs, y0, y1, fn) {
  const s = host.querySelector("svg"), g = sv("line", { y1: y0, y2: y1, class: "ax", style: "display:none;pointer-events:none" });
  s.setAttribute("data-xh", "1"); s.appendChild(g);
  s.addEventListener("mousemove", (ev) => {
    const r = s.getBoundingClientRect(), x = (ev.clientX - r.left) * (s.viewBox.baseVal.width / r.width);
    let b = 0, bd = 1e9; xs.forEach((v, i) => { const d = Math.abs(v - x); if (d < bd) { bd = d; b = i; } });
    g.setAttribute("x1", xs[b]); g.setAttribute("x2", xs[b]); g.style.display = "";
    const [title, rows] = fn(b); showTip(ev, title, rows); ev.stopPropagation();
  });
  s.addEventListener("mouseleave", () => { g.style.display = "none"; hideTip(); });
}

// ---- person tooltip and drawer ------------------------------------------------------------------
const people = () => K.ds.PP;
export function personRows(id) {
  const p = people()[id], s = K.ds.ST[id], chs = Object.entries(s.ch).sort((a, b) => b[1] - a[1]);
  return [["Contact", p.saved ? "Saved contact" : p.k === "b" ? "Not in contacts (sender id)" : "Not in contacts"], ["Number", p.raw], ["Calls", `${s.ci} in · ${s.co} out · ${s.cm} missed`], ["Talk time", s.talk ? dur(s.talk) : "none"],
    ["Messages", `${s.mi} in · ${s.mo} out`], ["First contact", fD(s.first)], ["Last contact", fD(s.last)], ["Channels", chs.map(([k, v]) => `${k} ${v}`).join(" · ")]];
}
const spark = (vals, col, label) => h("div", { class: "spk", role: "img", "aria-label": label }, vals.map((v, i) => h("i", { style: `height:${v ? Math.max(3, (v / Math.max(1, ...vals)) * 34) : 0}px;background:${typeof col === "function" ? col(i) : col}`, title: String(v) })));
export function openPerson(id) {
  const p = people()[id], s = K.ds.ST[id], calls = s.ci + s.co + s.cm, chs = Object.entries(s.ch).sort((a, b) => b[1] - a[1]);
  const mi = (t) => { const d = new Date(loc(t) * 1000); return d.getUTCFullYear() * 12 + d.getUTCMonth(); };
  const m0 = mi(s.first), m1 = mi(s.last), months = [];
  for (let m = m0; m <= m1; m++) months.push(s.mon[m] || 0);
  const kv = [["Calls", calls], ["Received / made / missed", `${s.ci} / ${s.co} / ${s.cm}`], ["Connected calls", s.conn], ["Talk time", s.talk ? dur(s.talk) : "none"], ["Longest call", s.long ? dur(s.long) : "none"],
    ["Night calls (00:00 to 05:59)", s.night], ["Messages in / out", `${s.mi} / ${s.mo}`], ["First contact", fD(s.first)], ["Last contact", fD(s.last)]];
  openDrawer(h("span", { class: "cor-group" }, p.saved ? "Saved contact" : p.k === "b" ? "Sender id, not in contacts" : "Not in contacts"), p.raw, [
    h("h3", { class: "text-[17px] font-semibold text-text-primary mt-3 break-all" }, p.l),
    h("div", { class: "pv" }, [
      h("div", { class: "bar", role: "img", "aria-label": "Channel mix" }, chs.map(([k, v]) => h("b", { style: `width:${(v / s.n) * 100}%;background:${chCssN(k)}`, title: `${k} ${v}` }))),
      legend(chs.map(([k, v]) => [chCssN(k), k, v])),
    ]),
    h("div", { class: "cor-dgrid mt-3" }, kv.flatMap(([k, v]) => [h("span", {}, k), h("code", {}, String(v))])),
    h("p", { class: "cor-dlab" }, "Per month"), h("div", { class: "pv" }, spark(months, "var(--color-accent-cyan)", "Contacts per month")),
    h("p", { class: "cor-dlab" }, "Hour of day (violet 00 to 05)"), h("div", { class: "pv" }, spark(s.h, (i) => (i < 6 ? "var(--color-secondary-violet)" : "var(--color-accent-cyan)"), "Contacts per hour of day")),
  ]);
}

// ---- cards -----------------------------------------------------------------------------------
/** Click and hover for any [data-pid]/[data-ent] element: phone people by default; a card may pass o.entity = {open(id), tip(id) -> [title, rows]}. */
K.entity = { open: (id) => openPerson(id), tip: (id) => [people()[id].l, personRows(id)] };
export const CARDS = [];
/** Filter strip for one card. spec: date, ch (channel names), sv, b3, dir, mdir, src (list), amt, nob, d0/d1 (bounds). */
export function mkFilter(host, spec, cb) {
  const ds = K.ds, chAll = ds ? [...ds.CH, "SMS"] : [];
  const ent = spec.ent ?? ((id) => ds.PP[id]); // entity lookup by id: phone people by default, any {saved,k} record otherwise
  const days = ds ? ds.EV.map((e) => e.dn) : [], lo = spec.d0 ?? Math.min(...days), hi = spec.d1 ?? Math.max(...days);
  const F = { g: Object.fromEntries((spec.groups || []).map((g) => [g.key, g.def ?? g.opts[0][0]])), d0: null, d1: null, chs: new Set((spec.ch || []).map((c) => chAll.indexOf(c))), sv: "all", dirs: new Set([0, 1, 2]), mdirs: new Set(["i", "o"]), src: new Set(spec.src || []), amin: 0 };
  const full = { chs: F.chs.size, src: F.src.size };
  const svOk = (p) => (spec.nob && p.k === "b" ? false : F.sv === "all" || (F.sv === "s" ? p.saved : F.sv === "u" ? (spec.b3 ? p.k === "u" : !p.saved) : p.k === "b"));
  F.active = () => (F.d0 != null || F.d1 != null ? 1 : 0) + (F.chs.size < full.chs ? 1 : 0) + (F.sv !== "all" ? 1 : 0) + (F.dirs.size < 3 ? 1 : 0) + (F.mdirs.size < 2 ? 1 : 0) + (F.src.size < full.src ? 1 : 0) + (F.amin > 0 ? 1 : 0) + (spec.groups || []).filter((g) => F.g[g.key] !== (g.def ?? g.opts[0][0])).length;
  F.day = (dn) => (F.d0 == null || dn >= F.d0) && (F.d1 == null || dn <= F.d1);
  F.okE = (e) => F.day(e.dn) && (!spec.ch || F.chs.has(e.ch)) && (!spec.dir || F.dirs.has(e.d)) && (!spec.sv || svOk(ent(e.p))) && !(spec.nob && ent(e.p).k === "b");
  F.okT = (x) => F.day(x.dn) && (!spec.mdir || F.mdirs.has(x.k)) && (!spec.src || F.src.has(x.b)) && x.a >= F.amin;
  const kids = [];
  const dateIn = (key, label) => h("label", { class: "fd" }, [label, h("input", { type: "date", class: "cor-input", "data-f": key, min: ymd(lo), max: ymd(hi), "aria-label": `${label} date`, onChange: (e) => { F[key] = e.target.value ? dayOfYmd(e.target.value) : null; upd(); } })]);
  const toggle = (label, set, val, attr, extra, all = [...set]) => h("button", { type: "button", class: "chip sm", [attr]: String(val), "aria-pressed": "true", title: "Shift-click to select more than one", onClick: (e) => { pick(set, val, e, all); for (const b of e.currentTarget.parentNode.children) if (b.matches("[aria-pressed]")) b.setAttribute("aria-pressed", String(set.has(b.matches(`[${attr}]`) ? (typeof val === "number" ? +b.getAttribute(attr) : b.getAttribute(attr)) : val))); upd(); } }, [extra, label]);
  if (spec.date) kids.push(dateIn("d0", "From"), dateIn("d1", "To"));
  if (spec.ch) kids.push(h("span", { class: "fg", role: "group", "aria-label": "Channel" }, spec.ch.map((c) => toggle(c, F.chs, chAll.indexOf(c), "data-ch", h("span", { class: "dot", style: `background:${chCssN(c)}` })))));
  if (spec.sv) kids.push(h("span", { class: "seg", role: "group", "aria-label": "Saved or not saved" }, [["all", "All"], ["s", "Saved"], ["u", "Not saved"], ...(spec.b3 ? [["b", "Alphanumeric"]] : [])].map(([k, l]) => h("button", { type: "button", "data-sv": k, "aria-pressed": String(k === "all"), onClick: (e) => { F.sv = k; host.querySelectorAll("[data-sv]").forEach((x) => x.setAttribute("aria-pressed", String(x === e.currentTarget))); upd(); } }, l))));
  if (spec.dir) kids.push(h("span", { class: "fg", role: "group", "aria-label": "Direction" }, ["Received", "Made", "Missed"].map((l, i) => toggle(l, F.dirs, i, "data-dir"))));
  if (spec.mdir) kids.push(h("span", { class: "fg", role: "group", "aria-label": "Direction of money" }, [["i", "Money in"], ["o", "Money out"]].map(([k, l]) => toggle(l, F.mdirs, k, "data-md"))));
  if (spec.src) kids.push(h("span", { class: "fg", role: "group", "aria-label": "Source" }, spec.src.map((s) => toggle(s, F.src, s, "data-src"))));
  if (spec.amt) kids.push(h("label", { class: "fd" }, ["At least ₹", h("input", { type: "number", class: "cor-input", min: 0, step: 100, value: 0, "data-f": "amin", style: "width:84px", "aria-label": "Minimum amount", onChange: (e) => { F.amin = Math.max(0, +e.target.value || 0); upd(); } })]));
  // generic option groups: spec.groups = [{key, label, opts: [[value, text]], def}], read as F.g[key]
  (spec.groups || []).forEach((g) => kids.push(h("span", { class: "fg", role: "group", "aria-label": g.label }, [h("span", { class: "mut" }, `${g.label} `), h("span", { class: "seg" }, g.opts.map(([v, t]) => h("button", { type: "button", "data-g": `${g.key}:${v}`, "aria-pressed": String(v === F.g[g.key]), onClick: () => { F.g[g.key] = v; host.querySelectorAll(`[data-g^="${g.key}:"]`).forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.g === `${g.key}:${v}`))); upd(); } }, t)))])));
  const clear_ = () => {
    (spec.groups || []).forEach((g) => { F.g[g.key] = g.def ?? g.opts[0][0]; host.querySelectorAll(`[data-g^="${g.key}:"]`).forEach((x) => x.setAttribute("aria-pressed", String(x.dataset.g === `${g.key}:${F.g[g.key]}`))); });
    F.d0 = F.d1 = null; F.sv = "all"; F.amin = 0; F.dirs = new Set([0, 1, 2]); F.mdirs = new Set(["i", "o"]);
    if (spec.ch) F.chs = new Set(spec.ch.map((c) => chAll.indexOf(c)));
    F.src = new Set(spec.src || []);
    host.querySelectorAll("input").forEach((i) => { i.value = i.dataset.f === "amin" ? 0 : ""; });
    host.querySelectorAll("[aria-pressed]").forEach((b) => { if (!b.dataset.g) b.setAttribute("aria-pressed", String(b.dataset.sv ? b.dataset.sv === "all" : true)); });
    upd();
  };
  F.clear = clear_;
  const fr = h("button", { type: "button", class: "chip sm fr", hidden: "hidden", onClick: clear_ }, "Reset filters");
  const upd = () => { fr.hidden = !F.active(); cb(); };
  host.replaceChildren(h("div", { class: "flt no-print", role: "group", "aria-label": "Filters" }, [...kids, fr]));
  return F;
}

/** A card: title, the correlation graph's tools (+ / − / Reset zoom / expand), filters, a zoomable body. */
export function Card(host, o) {
  const c = { o, z: 1, tips: [] };
  const btn = (a, text, label) => h("button", { type: "button", "data-a": a, "aria-label": label, title: label }, text);
  const fs = expandButton("Open full screen", null);
  fs.setAttribute("data-a", "fs");
  const zb = h("div", { class: `zb${o.fill ? " fill" : ""}` }, h("div", { class: "zi" }));
  const el_ = c.el = h("section", { class: `pv cw${o.cls ? ` ${o.cls}` : ""}` }, [
    h("div", { class: "chd" }, [
      h("div", { class: "chx" }, [h("div", { class: "lbl" }, o.title), o.sub ? h("div", { class: "mut csub" }, o.sub) : null]),
      h("div", { class: "cor-gtools no-print", role: "toolbar", "aria-label": `${o.title}: zoom and screen` }, [...(o.tools || []), btn("in", "+", "Zoom in"), btn("out", "−", "Zoom out"), btn("rs", "Reset zoom", "Reset zoom"), fs]),
    ]),
    o.ctrl ? h("div", { class: "cctl no-print" }, o.ctrl) : null,
    h("div", { class: "cflt" }), h("div", { class: "chead" }), zb,
    o.foot ? h("p", { class: "note cfoot" }, o.foot) : null,
  ]);
  host.appendChild(el_);
  const zi = c.zi = zb.firstChild;
  c.zb = zb; c.head = el_.querySelector(".chead");
  const apply = () => { if (o.mode === "svg") zi.style.width = `${c.z * 100}%`; else if (o.mode === "dom") zi.style.setProperty("--tz", c.z); };
  c.zoomBy = (f) => (o.zoom ? o.zoom(f) : (c.z = Math.max(0.5, Math.min(4, c.z * f)), apply()));
  c.reset = () => { c.F?.clear?.(); o.onReset?.(); if (o.reset) return o.reset(); c.z = 1; apply(); zb.scrollTo?.(0, 0); };
  c.W = () => c.forceW || Math.max(280, zb.clientWidth - 2);
  c.vis = () => zb.clientWidth > 0 && el_.isConnected;
  c.tt = (title, rows, color) => `${c.tips.push([title, rows, color]) - 1}`;
  c.draw = () => { if ((!c.vis() && !c.forceW) || !o.draw) return; c.tips = []; o.draw(zi, c.F, c); };
  c.layout = () => { const f = () => (o.onLayout ? o.onLayout() : c.draw()); f(); setTimeout(f, 160); };
  c.F = o.flt ? mkFilter(el_.querySelector(".cflt"), o.flt, () => (o.onFilter ? o.onFilter(c.F, c) : c.draw())) : null;
  el_.addEventListener("click", (ev) => {
    const b = ev.target.closest?.(".cor-gtools [data-a]");
    if (b) { const a = b.dataset.a; if (a === "in") c.zoomBy(1.25); else if (a === "out") c.zoomBy(0.8); else if (a === "rs") c.reset(); else if (a === "fs") c.toggleFull(); return; }
    const p = ev.target.closest?.("[data-pid],[data-ent]");
    if (p) { ev.preventDefault(); (o.entity ?? K.entity).open(p.dataset.ent ?? +p.dataset.pid); }
  });
  el_.addEventListener("keydown", (ev) => { if (ev.key !== "Enter") return; const p = ev.target.closest?.("[data-pid],[data-ent]"); if (p && p.tagName !== "BUTTON") (o.entity ?? K.entity).open(p.dataset.ent ?? +p.dataset.pid); });
  el_.addEventListener("mousemove", (ev) => {
    if (c.pinTip) return;
    const p = ev.target.closest?.("[data-pid],[data-ptip],[data-ent]");
    if (p) { const id = p.dataset.ent ?? +(p.dataset.pid ?? p.dataset.ptip), [tt, rr] = (o.entity ?? K.entity).tip(id); showTip(ev, tt, rr); return; }
    const t = ev.target.closest?.("[data-tt]");
    if (t && c.tips[+t.dataset.tt]) { const x = c.tips[+t.dataset.tt]; showTip(ev, x[0], x[1], x[2]); return; }
    const q = ev.target.closest?.("[data-tip]");
    if (q) { const [title, rows] = JSON.parse(q.dataset.tip); showTip(ev, title, rows); return; }
    hideTip();
  });
  el_.addEventListener("mouseleave", () => { if (!c.pinTip) hideTip(); });
  if (o.mode !== "graph") onPinch(zb, (f) => c.zoomBy(f), { touch: false });
  c.toggleFull = () => { if (c.full) closeExpanded(); else { c.full = true; expandInDialog(el_, o.title, () => c.layout(), () => { c.full = false; c.layout(); }); } };
  CARDS.push(c);
  return c;
}

/** Cards in views nobody opened still print: draw them at a fixed page width (main.js calls this after it builds the views). */
export function drawForPrint() { CARDS.forEach((c) => { if (!c.vis() && c.o.draw) { c.forceW = 860; c.draw(); c.forceW = 0; } }); }
export const redrawAll = (set) => set.forEach((c) => c.vis() && c.draw());

let wired = false;
/** Called once per dataset: zone flips and theme flips redraw every card; a window resize redraws the non-graph ones. */
export function useDataset(ds) {
  K.ds = ds;
  wireKit();
}
/** The zone/theme/resize redraws, with no phone dataset needed (the computer insight views call this alone). */
export function wireKit() {
  if (wired) return;
  wired = true;
  onDisplayTimezoneChange(() => { if (K.ds) relocalize(K.ds); CARDS.forEach((c) => c.vis() && (c.o.onZone ? c.o.onZone() : c.draw())); });
  onThemeChange(() => CARDS.forEach((c) => c.vis() && c.o.mode !== "graph" && c.draw()));
  let t;
  window.addEventListener("resize", () => { clearTimeout(t); t = setTimeout(() => CARDS.forEach((c) => c.vis() && c.o.mode !== "graph" && c.draw()), 70); });
}
export { clear, closeDrawer };
