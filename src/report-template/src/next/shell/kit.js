// Shared floating surfaces from the mockups' shell.js: tooltip, popover menu, detail sheet. Content is DOM nodes or specs, never HTML strings.
import { el, fmtN } from "../../modules/dom.js";
import { icon } from "./icons.js";
import { cleanText as ct } from "./text.js";
import { reduced as reducedMotion, slideIn } from "./motion.js";
import "../screens/top.css";

/** Tooltip spec -> node: { title, rows: [[label, value]], note }. */
export function tipNode(spec) {
  if (spec instanceof Node) return spec;
  return el("div", {}, [
    spec.title ? el("div", { class: "tt" }, ct(spec.title)) : null,
    ...(spec.rows ?? []).map(([l, v, sevCls]) => el("div", { class: "tl" }, [el("span", {}, [sevCls ? el("i", { class: `sevdot ${sevCls}` }) : null, sevCls ? " " : "", ct(l)]), v == null || v === "" ? null : el("b", {}, ct(String(v)))])),
    spec.note ? el("div", { class: "t-footnote c-3", style: "margin-top:6px" }, ct(spec.note)) : null,
  ]);
}

let tipEl = null;
const tipHost = () => tipEl || (tipEl = document.body.appendChild(el("div", { class: "tip tip-fixed", role: "tooltip", hidden: "" })));
const put = (spec) => { const t = tipHost(); t.replaceChildren(tipNode(spec)); t.hidden = false; return t; };
export const tip = {
  hide() { if (tipEl) tipEl.hidden = true; },
  at(spec, x, y) {
    const t = put(spec), r = t.getBoundingClientRect();
    t.style.left = Math.max(8, Math.min(x + 16, innerWidth - r.width - 12)) + "px";
    t.style.top = (y + 18 + r.height > innerHeight ? y - r.height - 12 : y + 18) + "px";
  },
  near(node, spec) {
    const b = node.getBoundingClientRect(), t = put(spec), r = t.getBoundingClientRect();
    t.style.left = Math.max(8, Math.min(b.left + b.width / 2 - r.width / 2, innerWidth - r.width - 8)) + "px";
    t.style.top = Math.min(b.bottom + 12, innerHeight - r.height - 8) + "px";
  },
  /** fn(target) returns a spec or null; wired for pointer hover and keyboard focus */
  bind(root, sel, fn) {
    root.addEventListener("pointermove", (e) => { const t = e.target.closest?.(sel); const s = t && fn(t); if (!s) return tip.hide(); tip.at(s, e.clientX, e.clientY); });
    root.addEventListener("pointerleave", tip.hide);
    root.addEventListener("focusin", (e) => { const t = e.target.closest?.(sel); const s = t && fn(t); if (s) tip.near(t, s); });
    root.addEventListener("focusout", tip.hide);
  },
};

/** Popover menu anchored under a button. items: [[label, fn, checked?]] or ["-", sectionLabel]. */
export function menu(anchor, items) {
  // a second click on the same trigger closes the menu instead of reopening it
  const was = document.querySelector(".menu.pop-anchored");
  document.querySelectorAll(".menu").forEach((m) => m.remove());
  if (was && was._anchor === anchor) { was._off?.(false); return; }
  const m = el("div", { class: "menu pop-anchored", role: "menu" }, items.map((it) => it[0] === "-"
    ? el("div", { class: "t-caption c-3", style: "padding:8px 12px 4px" }, it[1])
    : el("button", { role: "menuitem", onClick: () => { off(); it[1](); } }, [el("span", { class: "ck" }, it[2] ? icon("check") : null), it[0]])));
  document.body.append(m);
  const r = anchor.getBoundingClientRect();
  m.style.top = r.bottom + 8 + "px"; m.style.left = Math.max(12, Math.min(r.left, innerWidth - 260)) + "px";
  const out = (e) => { if (!m.contains(e.target) && !anchor.contains(e.target)) off(false); };
  const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); off(); } };
  function off(refocus = true) { m.remove(); document.removeEventListener("pointerdown", out, true); document.removeEventListener("keydown", esc, true); if (refocus) anchor.focus(); }
  m._anchor = anchor; m._off = off;
  setTimeout(() => { document.addEventListener("pointerdown", out, true); document.addEventListener("keydown", esc, true); }, 0);
  m.querySelector("button")?.focus();
}

let cur = null;
const FOCUSABLE = 'button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])';
// holds the page at its current dim for one frame so a sheet swapped for an artifact view (or back) does not flash the page
const still = () => { const p = document.querySelector(".page"); if (!p) return; p.style.transition = "none"; requestAnimationFrame(() => requestAnimationFrame(() => { p.style.transition = ""; })); };
// flags a panel-to-panel hand-over for two frames so the next panel (sheet or record drawer) opens in place, with no slide or fade
const handover = () => { const d = document.documentElement; d.setAttribute("data-handover", ""); requestAnimationFrame(() => requestAnimationFrame(() => d.removeAttribute("data-handover"))); };
function close(instant) {
  if (!cur) return;
  if (instant) handover();
  const { s, scrim, opener, onClose } = cur; cur = null; tip.hide();
  const done = () => { s.remove(); scrim.remove(); if (instant) still(); document.body.classList.remove("has-sheet"); opener?.focus?.({ preventScroll: true }); onClose?.(); };
  if (instant) return done();
  s.classList.add("pre"); scrim.classList.remove("in"); setTimeout(done, 300);
}
const slideView = (dir) => slideIn([cur.s.querySelector(".sheet-head > div"), cur.s.querySelector(".sheet-body")], dir);
// paints one view of the stack: header (with Back when deeper than one), body and foot
function paint() {
  const { s, stack } = cur, v = stack.at(-1), head = s.querySelector(".sheet-head"), body = s.querySelector(".sheet-body");
  s.setAttribute("aria-label", v.label ?? v.title);
  const back = stack.length > 1 ? el("button", { class: "btn sheet-back", "data-back": "", "aria-label": "Back", onClick: () => pop() }, [icon("chevL"), "Back"]) : null;
  head.replaceChildren(...[el("div", { style: "flex:1;min-width:0" }, [back, el("h2", { class: "t-title3 sheet-title" }, ct(v.title)), v.sub ? el("div", { class: "t-subhead c-3 sheet-sub" }, ct(v.sub)) : null]),
    el("button", { class: "btn round", "data-close": "", "aria-label": "Close Details", onClick: () => close() }, icon("x"))]);
  body.replaceChildren(...[v.body ?? []].flat(Infinity).filter(Boolean));
  body.scrollTop = v.scroll ?? 0;
  s.querySelector(".sheet-foot")?.remove();
  if (v.foot) s.append(el("div", { class: "sheet-foot" }, v.foot));
}
function pop() {
  if (!cur || cur.stack.length < 2) return;
  cur.stack.pop(); paint(); slideView(-1); (cur.s.querySelector("[data-back]") ?? cur.s.querySelector("[data-close]"))?.focus({ preventScroll: true });
}
/** Detail sheet: { label, title, sub, body: Node|Node[], foot: Node|Node[], onClose }. Esc, scrim and [data-close] close it; focus is trapped and restored. */
function open({ label, title, sub, body, foot, onClose }) {
  close(true);
  const opener = document.activeElement, inPlace = document.documentElement.hasAttribute("data-handover"), scrim = el("div", { class: inPlace ? "scrim in" : "scrim" }); // born visible on a hand-over, so nothing fades
  const s = el("aside", { class: `sheet ${inPlace ? "" : "pre "}anim`, role: "dialog", "aria-modal": "true", tabindex: "-1" }, [el("div", { class: "sheet-head" }), el("div", { class: "sheet-body" })]);
  document.body.append(scrim, s); document.body.classList.add("has-sheet");
  cur = { s, scrim, opener, onClose, stack: [{ label, title, sub, body, foot }] };
  paint();
  scrim.addEventListener("click", () => close());
  if (inPlace) { scrim.classList.add("in"); s.querySelector("[data-close]").focus({ preventScroll: true }); return s; }
  requestAnimationFrame(() => requestAnimationFrame(() => { s.classList.remove("pre"); scrim.classList.add("in"); s.querySelector("[data-close]").focus({ preventScroll: true }); }));
  return s;
}
/** Opens a view above the current one (the previous view and its scroll are kept; the header shows Back). With no sheet open it behaves as open. */
function push(spec) {
  if (!cur) return open(spec);
  const top = cur.stack.at(-1); top.scroll = cur.s.querySelector(".sheet-body").scrollTop;
  cur.stack.push(spec); paint(); slideView(1); cur.s.querySelector("[data-back]")?.focus({ preventScroll: true });
  return cur.s;
}
/** Snapshot of the open sheet (its views and the scroll of the top one); the returned function reopens it, or undefined when no sheet is open. Used as a drawer's onBack. */
function save() {
  if (!cur) return undefined;
  const { stack, onClose } = cur; stack.at(-1).scroll = cur.s.querySelector(".sheet-body").scrollTop;
  const keep = stack.map((v) => ({ ...v }));
  return () => { const [first, ...rest] = keep; still(); const s = open({ ...first, onClose }); s.classList.remove("pre"); cur.scrim.classList.add("in"); cur.stack = [{ ...first }, ...rest.map((v) => ({ ...v }))]; paint(); };
}
export const sheet = { open, push, close, back: pop, save, depth: () => cur?.stack.length ?? 0 };
document.addEventListener("keydown", (e) => {
  if (!cur) return;
  if (e.key === "Escape") { e.preventDefault(); close(); }
  if (e.key === "Tab") {
    const f = [...cur.s.querySelectorAll(FOCUSABLE)].filter((x) => !x.disabled); if (!f.length) return;
    const a = f[0], z = f[f.length - 1];
    if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); }
  }
});

/** Scrolls a deep-link target to the top of its scroller (page or sheet), re-aiming every frame so late layout cannot leave it low, then tints it for 1 s once it has arrived; a target near the end stops at the scroller's own end (no spacer); a static fill under reduced motion. */
export function landOn(node) {
  if (!node) return;
  const rm = reducedMotion(), sb = node.closest(".sheet-body"), margin = sb ? 12 : 88; // clears the sticky toolbar, or the panel edge
  const sc = sb ?? document.scrollingElement ?? document.documentElement;
  const top = () => node.getBoundingClientRect().top - (sb ? sb.getBoundingClientRect().top : 0) - margin;
  const t0 = performance.now(); let calm = 0;
  const done = () => { node.classList.remove("landed"); void node.offsetWidth; node.classList.add("landed"); setTimeout(() => node.classList.remove("landed"), 1000); };
  const step = () => {
    if (!node.isConnected) return;
    const want = Math.min(Math.max(0, sc.scrollHeight - sc.clientHeight), sc.scrollTop + top()), d = want - sc.scrollTop; // clamped to the natural max scroll
    if (Math.abs(d) < 1.5) { if (++calm >= 2) return done(); } else calm = 0;
    if (performance.now() - t0 > 1800) return done();
    sc.scrollTop = rm || Math.abs(d) < 3 ? want : sc.scrollTop + d * 0.28;
    requestAnimationFrame(step);
  };
  step();
}

/** Severity pill. kind 'fde' (solid + lock) or 'ioc' (outlined + target) split Critical. */
export function sevPill(tier, kind, text) {
  const names = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
  return el("span", { class: `sev ${tier}${kind ? " " + kind : ""}` }, [kind === "fde" ? icon("lock") : kind === "ioc" ? icon("target") : null, text ?? names[tier]]);
}

/** Zoom/reset/expand cluster used by every chart card. h: { zin, zout, reset, expand } callbacks. */
export function vizTools(h) {
  const b = (n, label, fn) => el("button", { type: "button", "aria-label": label, title: label, onClick: fn }, icon(n));
  const zin = b("zoomIn", "Zoom In", h.zin), zout = b("zoomOut", "Zoom Out", h.zout), reset = b("reset", "Reset View", h.reset), exp = b("expand", "Expand", h.expand);
  return { node: el("div", { class: "viz-tools", role: "toolbar", "aria-label": "Chart view" }, [zin, zout, reset, exp]), zin, zout, reset, exp };
}

/** Sticky right-hand jump nav with scroll-spy; below 1100px it is a sticky chip row. sections: [{ id, label, el }] -> layout Element (.layout2). */
export function sectionNav(sections) {
  const main = el("div", { class: "layout2-main" }, sections.map((s) => { s.el.id = s.id; s.el.style.scrollMarginTop = "calc(var(--toolbar-h) + 24px)"; return s.el; }));
  const links = sections.map((s, i) => el("a", { href: `#${s.id}`, "aria-current": String(i === 0), onClick: (e) => { e.preventDefault(); s.el.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); links.forEach((a) => a.setAttribute("aria-current", String(a === e.currentTarget))); } }, s.label));
  const toc = el("nav", { class: "toc no-print", "aria-label": "On This Page" }, [el("h2", {}, "On This Page"), ...links]);
  const layout = el("div", { class: "layout2" }, [main, toc]);
  if (typeof IntersectionObserver === "function") {
    const io = new IntersectionObserver((es) => es.forEach((en) => { if (en.isIntersecting) links.forEach((a) => a.setAttribute("aria-current", String(a.getAttribute("href") === `#${en.target.id}`))); }), { rootMargin: "-20% 0px -70% 0px" });
    sections.forEach((s) => io.observe(s.el));
  }
  return layout;
}

const MON = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], DAYMS = 864e5;
const isoOf = (t) => new Date(t).toISOString().slice(0, 10);
const longDay = (iso) => new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

const WD3 = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const dow = (iso) => new Date(`${iso}T00:00:00Z`).getUTCDay();
const shortDay = (iso) => new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

/**
 * Activity calendar for "when was this person at the machine, and what happened on the days that matter".
 * A heatmap of 53 week columns x 7 rows that fills any width (paged by year); days with findings carry a severity ring, days that stand out carry a dot
 * (filled: far above the usual; hollow: mostly 00:00 to 05:59), a row of jump chips names them, an hour x weekday grid shows when the person normally works,
 * and a day opens its quarter-hour profile plus whatever opts.panel(day) adds.
 * dayCounts: Map|object|[[ 'YYYY-MM-DD', n ]]. opts: { end, quarter(day) -> number[96]|null, panel(day, n) -> Node|null, onDay(day, n, event), onPage(endIso), ring(day) -> tier|null, dim(day) -> bool, tip(day, n) -> [[label, value]], selected, label }.
 * Returns an Element with .select(day).
 */
export function activityCalendar(dayCounts, opts = {}) {
  const counts = dayCounts instanceof Map ? dayCounts : new Map(Array.isArray(dayCounts) ? dayCounts : Object.entries(dayCounts ?? {}));
  const days = [...counts.keys()].sort(), first = days[0], last = days[days.length - 1];
  const root = el("div", { class: "acal" });
  if (!days.length) { root.appendChild(el("p", { class: "empty-state" }, "No dated activity recorded.")); root.select = () => {}; return root; }
  const vals = [...counts.values()].filter((n) => n > 0).sort((a, b) => a - b), act = days.filter((d) => counts.get(d) > 0);
  const q = (p) => vals[Math.min(vals.length - 1, Math.floor(vals.length * p))] ?? 1, cuts = [q(.25), q(.5), q(.75), q(.92)];
  const level = (n) => (n <= 0 ? 0 : cuts.findIndex((c) => n <= c) + 1 || 5), ALPHA = [0, 22, 40, 60, 80, 100];
  // what stands out: spikes against the person's own normal, late-night days, a return after a long quiet stretch
  const fence = Math.max(4 * (vals[Math.floor(vals.length / 2)] ?? 0), q(.75) + 3 * (q(.75) - q(.25)), 20);
  const spike = new Set(vals.length >= 8 ? act.filter((d) => counts.get(d) > fence) : []), night = new Set(), pat = Array.from({ length: 7 }, () => new Array(24).fill(0));
  let patTot = 0, nightTot = 0;
  for (const d of act) {
    const qs = opts.quarter?.(d); if (!qs) continue;
    const w = dow(d); let dt = 0, nt = 0;
    for (let i = 0; i < 96; i++) { const v = qs[i] || 0; pat[w][i >> 2] += v; dt += v; if (i < 24) nt += v; }
    patTot += dt; nightTot += nt;
    if (dt >= 10 && nt / dt >= 0.4) night.add(d);
  }
  let gapDay = null, gapN = 0;
  act.forEach((d, i) => { if (i) { const g = (Date.parse(d) - Date.parse(act[i - 1])) / DAYMS - 1; if (g >= 7 && g > gapN) { gapN = g; gapDay = d; } } });
  const busiest = act.reduce((b, d) => (counts.get(d) > (counts.get(b) ?? 0) ? d : b), act[0]);
  const flags = (d) => [spike.has(d) ? "Far above the usual level for this machine" : null, night.has(d) ? "Mostly between 00:00 and 05:59" : null, d === gapDay ? `First activity after ${gapN} quiet days` : null, d === first ? "First activity on this machine" : null].filter(Boolean);
  const mondayOf = (t) => t - ((new Date(t).getUTCDay() + 6) % 7) * DAYMS;
  let end = Date.parse(`${opts.end ?? last}T00:00:00Z`), sel = opts.selected ?? null;
  const head = el("div", { class: "acal-head no-print" }), grid = el("div", { class: "acal-grid", role: "grid", "aria-label": opts.label ?? "Activity by day" }), months = el("div", { class: "acal-months", "aria-hidden": "true" }), strip = el("div", { class: "acal-strip" });
  const legend = el("div", { class: "acal-legend" }, [opts.ring ? el("span", { class: "acal-key" }, [el("i", { class: "ringkey" }), "Ring: day with a finding"]) : null, el("span", { class: "grow" }), el("span", {}, "Less"), ...[1, 2, 3, 4, 5].map((l) => el("i", { style: `--a:${ALPHA[l]}%` })), el("span", {}, "More")]);
  const cyc = new Map(), chipFor = (mark, label, list) => list.length ? el("button", { type: "button", class: "chip acal-note", title: "Jump to the next day", onClick: () => { const k = cyc.get(label) ?? 0; cyc.set(label, k + 1); root.select(list[k % list.length]); } }, [mark ? el("i", { class: `mk ${mark}`, "aria-hidden": "true" }) : null, label]) : null;
  const notes = el("div", { class: "acal-notes no-print" }, [
    chipFor("", `Busiest day, ${shortDay(busiest)}`, [busiest]),
    chipFor("spike", `${fmtN(spike.size)} unusually busy day${spike.size === 1 ? "" : "s"}`, [...spike]),
    chipFor("night", `${fmtN(night.size)} late-night day${night.size === 1 ? "" : "s"}`, [...night]),
    gapDay ? chipFor("", `Back after ${fmtN(gapN)} quiet days, ${shortDay(gapDay)}`, [gapDay]) : null,
    days.length > 1 ? chipFor("", `First activity, ${shortDay(first)}`, [first]) : null].filter(Boolean));
  const hourGrid = () => {
    if (!patTot) return null;
    const mx = Math.max(...pat.flat(), 1), cells = [], ord = [1, 2, 3, 4, 5, 6, 0];
    let bw = 0, bh = 0, bv = -1; pat.forEach((r, w) => r.forEach((v, h) => { if (v > bv) { bv = v; bw = w; bh = h; } }));
    ord.forEach((w) => { cells.push(el("span", { class: "hg-wd" }, WD3[w])); pat[w].forEach((v, h) => cells.push(el("span", { class: "hg-c", "data-w": w, "data-h": h, style: `--a:${v ? Math.max(10, Math.round(v / mx * 100)) : 0}%` }))); });
    cells.push(el("span", {}), ...Array.from({ length: 24 }, (_, h) => el("span", { class: "hg-h" }, h % 6 === 0 ? String(h).padStart(2, "0") : "")));
    const g = el("div", { class: "hg-grid", role: "img", "aria-label": "Activity by weekday and hour" }, cells);
    tip.bind(g, ".hg-c", (c) => ({ title: `${WD3[+c.dataset.w]} ${String(c.dataset.h).padStart(2, "0")}:00`, rows: [["Recorded Actions", fmtN(pat[+c.dataset.w][+c.dataset.h])]] }));
    return el("div", { class: "acal-hours" }, [el("div", { class: "acal-qh" }, [el("b", {}, "Activity by Hour"), el("span", { class: "c-3" }, `Most active ${WD3[bw]} ${String(bh).padStart(2, "0")}:00. ${Math.round(nightTot / patTot * 100)}% of recorded actions fall between 00:00 and 05:59.`)]), g]);
  };
  root.append(head, notes, el("div", { class: "acal-body" }, [el("div", { class: "acal-wd", "aria-hidden": "true" }, ["Mon", "", "Wed", "", "Fri", "", ""].map((d) => el("span", {}, d))), el("div", { class: "acal-main" }, [months, grid])]), legend, hourGrid() ?? "", strip);
  const drawStrip = () => {
    if (!sel) return strip.replaceChildren();
    const qs = opts.quarter?.(sel), n = counts.get(sel) ?? 0, fl = flags(sel);
    const bars = qs ? [el("div", { class: "acal-q" }, qs.map((v, i) => el("i", { "data-i": i, style: `height:${v ? Math.max(6, Math.round(v / Math.max(...qs, 1) * 100)) : 0}%`, title: `${String(i >> 2).padStart(2, "0")}:${String((i & 3) * 15).padStart(2, "0")}–${String(i >> 2).padStart(2, "0")}:${String((i & 3) * 15 + 14).padStart(2, "0")} · ${fmtN(v)} ${v === 1 ? "event" : "events"}` }))), el("div", { class: "acal-qa", "aria-hidden": "true" }, ["00", "06", "12", "18", "24"].map((h) => el("span", {}, h))), el("div", { class: "acal-axis t-footnote c-3", style: "text-align:center;margin-top:2px" }, "Hour of Day")] : [];
    strip.replaceChildren(el("div", { class: "acal-qh" }, [el("b", {}, longDay(sel)), el("span", { class: "c-3" }, `${fmtN(n)} ${n === 1 ? "event" : "events"}`)]), fl.length ? el("div", { class: "acal-flags" }, fl.map((t) => el("span", { class: "chip sm" }, t))) : "", ...bars, opts.panel?.(sel, n) ?? "");
  };
  function draw() {
    const start = mondayOf(end) - 52 * 7 * DAYMS, from = start, to = end;
    head.replaceChildren(el("span", { class: "t-subhead c-2" }, `${isoOf(from)} to ${isoOf(to)}`), el("span", { class: "grow" }),
      el("button", { type: "button", class: "btn", disabled: isoOf(from) <= first ? "" : null, onClick: () => { end -= 364 * DAYMS; opts.onPage?.(isoOf(end)); draw(); } }, "Earlier Year"),
      el("button", { type: "button", class: "btn", disabled: isoOf(to) >= last ? "" : null, onClick: () => { end = Math.min(Date.parse(`${last}T00:00:00Z`), end + 364 * DAYMS); opts.onPage?.(isoOf(end)); draw(); } }, "Later Year"));
    const cells = [], lab = [];
    for (let i = 0; i < 53 * 7; i++) {
      const t = start + i * DAYMS, day = isoOf(t), n = counts.get(day) ?? 0, inWin = t <= end, col = Math.floor(i / 7);
      if (new Date(t).getUTCDate() <= 7 && i % 7 === 0 && !(lab.at(-1) && col - lab.at(-1)[0] < 3)) lab.push([col, MON[new Date(t).getUTCMonth()]]);
      if (!inWin) { cells.push(el("span", { class: "acal-c off" })); continue; }
      const ring = opts.ring?.(day), cls = `acal-c${ring ? ` ring-${ring}` : ""}${n || ring ? " has" : ""}${spike.has(day) ? " spike" : ""}${night.has(day) ? " night" : ""}${opts.dim?.(day) ? " dim" : ""}${day === sel ? " sel" : ""}`;
      cells.push(el(n || ring ? "button" : "span", { class: cls, "data-day": day, style: `--a:${ALPHA[level(n)]}%${ring ? `` : ""}`, ...(n || ring ? { type: "button", "aria-label": `${longDay(day)}, ${n} events${ring ? `, ${ring} finding` : ""}` } : {}) }));
    }
    grid.replaceChildren(...cells);
    months.replaceChildren(...lab.map(([c, m]) => el("span", { style: `grid-column:${c + 1} / span 3` }, m)));
    drawStrip();
  }
  const pick = (day, e) => { sel = day; grid.querySelectorAll(".sel").forEach((x) => x.classList.remove("sel")); grid.querySelector(`[data-day="${day}"]`)?.classList.add("sel"); drawStrip(); opts.onDay?.(day, counts.get(day) ?? 0, e); };
  grid.addEventListener("click", (e) => { const c = e.target.closest("[data-day]"); if (c && c.tagName === "BUTTON") pick(c.dataset.day, e); });
  tip.bind(grid, "[data-day]", (c) => { const day = c.dataset.day, n = counts.get(day) ?? 0; return { title: longDay(day), rows: [...(opts.tip?.(day, n) ?? [["Activity", n ? `${fmtN(n)} actions` : "None recorded"]]), ...flags(day).map((t) => [t, ""])] }; });
  root.select = (day) => { if (day) { const t = Date.parse(`${day}T00:00:00Z`); if (t > end || t < mondayOf(end) - 52 * 7 * DAYMS) { end = Math.min(Date.parse(`${last}T00:00:00Z`), t + 26 * 7 * DAYMS); draw(); } } pick(day, null); };
  draw();
  return root;
}
