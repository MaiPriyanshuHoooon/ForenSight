// Shared floating surfaces from the mockups' shell.js: tooltip, popover menu, detail sheet. Content is DOM nodes or specs, never HTML strings.
import { el, fmtN } from "../../modules/dom.js";
import { icon } from "./icons.js";
import { cleanText as ct } from "./text.js";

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
    t.style.left = Math.min(x + 16, innerWidth - r.width - 12) + "px";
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
  document.querySelectorAll(".menu").forEach((m) => m.remove());
  const m = el("div", { class: "menu", role: "menu" }, items.map((it) => it[0] === "-"
    ? el("div", { class: "t-caption c-3", style: "padding:8px 12px 4px" }, it[1])
    : el("button", { role: "menuitem", onClick: () => { off(); it[1](); } }, [el("span", { class: "ck" }, it[2] ? icon("check") : null), it[0]])));
  document.body.append(m);
  const r = anchor.getBoundingClientRect();
  m.style.top = r.bottom + 8 + "px"; m.style.left = Math.max(12, Math.min(r.left, innerWidth - 260)) + "px";
  const out = (e) => { if (!m.contains(e.target)) off(false); };
  const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); off(); } };
  function off(refocus = true) { m.remove(); document.removeEventListener("pointerdown", out, true); document.removeEventListener("keydown", esc, true); if (refocus) anchor.focus(); }
  setTimeout(() => { document.addEventListener("pointerdown", out, true); document.addEventListener("keydown", esc, true); }, 0);
  m.querySelector("button")?.focus();
}

let cur = null;
const FOCUSABLE = 'button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])';
function close(instant) {
  if (!cur) return;
  const { s, scrim, opener, onClose } = cur; cur = null; tip.hide();
  const done = () => { s.remove(); scrim.remove(); document.body.classList.remove("has-sheet"); opener?.focus?.(); onClose?.(); };
  if (instant) return done();
  s.classList.add("pre"); scrim.classList.remove("in"); setTimeout(done, 300);
}
/** Detail sheet: { label, title, sub, body: Node|Node[], foot: Node|Node[], onClose }. Esc, scrim and [data-close] close it; focus is trapped and restored. */
function open({ label, title, sub, body, foot, onClose }) {
  close(true);
  const opener = document.activeElement, scrim = el("div", { class: "scrim" });
  const s = el("aside", { class: "sheet pre anim", role: "dialog", "aria-modal": "true", "aria-label": label ?? title, tabindex: "-1" }, [
    el("div", { class: "sheet-head" }, [el("div", { style: "flex:1;min-width:0" }, [el("h2", { class: "t-title3 sheet-title" }, ct(title)), sub ? el("div", { class: "t-subhead c-3 sheet-sub" }, ct(sub)) : null]),
      el("button", { class: "btn round", "data-close": "", "aria-label": "Close details", onClick: () => close() }, icon("x"))]),
    el("div", { class: "sheet-body" }, body),
    foot ? el("div", { class: "sheet-foot" }, foot) : null,
  ]);
  document.body.append(scrim, s); document.body.classList.add("has-sheet");
  cur = { s, scrim, opener, onClose };
  scrim.addEventListener("click", () => close());
  requestAnimationFrame(() => requestAnimationFrame(() => { s.classList.remove("pre"); scrim.classList.add("in"); s.querySelector("[data-close]").focus({ preventScroll: true }); }));
  return s;
}
export const sheet = { open, close };
document.addEventListener("keydown", (e) => {
  if (!cur) return;
  if (e.key === "Escape") { e.preventDefault(); close(); }
  if (e.key === "Tab") {
    const f = [...cur.s.querySelectorAll(FOCUSABLE)].filter((x) => !x.disabled); if (!f.length) return;
    const a = f[0], z = f[f.length - 1];
    if (e.shiftKey && document.activeElement === a) { e.preventDefault(); z.focus(); } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus(); }
  }
});

/** Severity pill. kind 'fde' (solid + lock) or 'ioc' (outlined + target) split Critical. */
export function sevPill(tier, kind, text) {
  const names = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
  return el("span", { class: `sev ${tier}${kind ? " " + kind : ""}` }, [kind === "fde" ? icon("lock") : kind === "ioc" ? icon("target") : null, text ?? names[tier]]);
}

/** Zoom/reset/expand cluster used by every chart card. h: { zin, zout, reset, expand } callbacks. */
export function vizTools(h) {
  const b = (n, label, fn) => el("button", { type: "button", "aria-label": label, title: label, onClick: fn }, icon(n));
  const zin = b("zoomIn", "Zoom in", h.zin), zout = b("zoomOut", "Zoom out", h.zout), reset = b("reset", "Reset view", h.reset), exp = b("expand", "Expand", h.expand);
  return { node: el("div", { class: "viz-tools", role: "toolbar", "aria-label": "Chart view" }, [zin, zout, reset, exp]), zin, zout, reset, exp };
}

/** Sticky right-hand jump nav with scroll-spy; below 1100px it is a sticky chip row. sections: [{ id, label, el }] -> layout Element (.layout2). */
export function sectionNav(sections) {
  const main = el("div", { class: "layout2-main" }, sections.map((s) => { s.el.id = s.id; s.el.style.scrollMarginTop = "calc(var(--toolbar-h) + 24px)"; return s.el; }));
  const links = sections.map((s, i) => el("a", { href: `#${s.id}`, "aria-current": String(i === 0), onClick: (e) => { e.preventDefault(); s.el.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }); links.forEach((a) => a.setAttribute("aria-current", String(a === e.currentTarget))); } }, s.label));
  const toc = el("nav", { class: "toc no-print", "aria-label": "On this page" }, [el("h2", {}, "On this page"), ...links]);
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

/**
 * Responsive activity heatmap, 53 week columns x 7 rows that fill any width, paged by year (Earlier / Later).
 * dayCounts: Map|object|[[ 'YYYY-MM-DD', n ]]. opts: { end, quarter(day) -> number[96]|null, onDay(day, n, event), onPage(endIso), ring(day) -> tier|null, dim(day) -> bool, tip(day, n) -> [[label, value]], selected, label }.
 * Returns an Element with .select(day). Clicking a day calls onDay and, when quarter() gives data, shows that day's quarter-hour strip below.
 */
export function activityCalendar(dayCounts, opts = {}) {
  const counts = dayCounts instanceof Map ? dayCounts : new Map(Array.isArray(dayCounts) ? dayCounts : Object.entries(dayCounts ?? {}));
  const days = [...counts.keys()].sort(), first = days[0], last = days[days.length - 1];
  const root = el("div", { class: "acal" });
  if (!days.length) { root.appendChild(el("p", { class: "empty-state" }, "No dated activity.")); root.select = () => {}; return root; }
  const vals = [...counts.values()].filter((n) => n > 0).sort((a, b) => a - b);
  const q = (p) => vals[Math.min(vals.length - 1, Math.floor(vals.length * p))] ?? 1, cuts = [q(.25), q(.5), q(.75), q(.92)];
  const level = (n) => (n <= 0 ? 0 : cuts.findIndex((c) => n <= c) + 1 || 5), ALPHA = [0, 22, 40, 60, 80, 100];
  const mondayOf = (t) => t - ((new Date(t).getUTCDay() + 6) % 7) * DAYMS;
  let end = Date.parse(`${opts.end ?? last}T00:00:00Z`), sel = opts.selected ?? null;
  const head = el("div", { class: "acal-head no-print" }), grid = el("div", { class: "acal-grid", role: "grid", "aria-label": opts.label ?? "Activity by day" }), months = el("div", { class: "acal-months", "aria-hidden": "true" }), strip = el("div", { class: "acal-strip" });
  const legend = el("div", { class: "acal-legend" }, [el("span", {}, "Less"), ...[1, 2, 3, 4, 5].map((l) => el("i", { style: `--a:${ALPHA[l]}%` })), el("span", {}, "More")]);
  root.append(head, el("div", { class: "acal-body" }, [el("div", { class: "acal-wd", "aria-hidden": "true" }, ["Mon", "", "Wed", "", "Fri", "", ""].map((d) => el("span", {}, d))), el("div", { class: "acal-main" }, [months, grid])]), legend, strip);
  const drawStrip = () => {
    const qs = sel && opts.quarter?.(sel);
    if (!qs) return strip.replaceChildren();
    const mx = Math.max(...qs, 1), total = qs.reduce((a, b) => a + b, 0);
    const bars = el("div", { class: "acal-q" }, qs.map((v, i) => el("i", { "data-i": i, style: `height:${v ? Math.max(6, Math.round(v / mx * 100)) : 0}%`, title: `${String(i >> 2).padStart(2, "0")}:${String((i & 3) * 15).padStart(2, "0")} · ${v}` })));
    strip.replaceChildren(el("div", { class: "acal-qh" }, [el("b", {}, longDay(sel)), el("span", { class: "c-3" }, `${fmtN(total)} acts`)]), bars, el("div", { class: "acal-qa", "aria-hidden": "true" }, ["00", "06", "12", "18", "24"].map((h) => el("span", {}, h))));
  };
  function draw() {
    const start = mondayOf(end) - 52 * 7 * DAYMS, from = start, to = end;
    head.replaceChildren(el("span", { class: "t-subhead c-2" }, `${isoOf(from)} to ${isoOf(to)}`), el("span", { class: "grow" }),
      el("button", { type: "button", class: "btn", disabled: isoOf(from) <= first ? "" : null, onClick: () => { end -= 364 * DAYMS; opts.onPage?.(isoOf(end)); draw(); } }, "Earlier year"),
      el("button", { type: "button", class: "btn", disabled: isoOf(to) >= last ? "" : null, onClick: () => { end = Math.min(Date.parse(`${last}T00:00:00Z`), end + 364 * DAYMS); opts.onPage?.(isoOf(end)); draw(); } }, "Later year"));
    const cells = [], lab = [];
    for (let i = 0; i < 53 * 7; i++) {
      const t = start + i * DAYMS, day = isoOf(t), n = counts.get(day) ?? 0, inWin = t <= end, col = Math.floor(i / 7);
      if (new Date(t).getUTCDate() <= 7 && i % 7 === 0 && !(lab.at(-1) && col - lab.at(-1)[0] < 3)) lab.push([col, MON[new Date(t).getUTCMonth()]]);
      if (!inWin) { cells.push(el("span", { class: "acal-c off" })); continue; }
      const ring = opts.ring?.(day), cls = `acal-c${n ? " has" : ""}${opts.dim?.(day) ? " dim" : ""}${day === sel ? " sel" : ""}`;
      const c = el(n ? "button" : "span", { class: cls, "data-day": day, style: `--a:${ALPHA[level(n)]}%${ring ? `;box-shadow:0 0 0 1.5px var(--sev-${ring}) inset` : ""}`, ...(n ? { type: "button", "aria-label": `${longDay(day)}, ${n} acts` } : {}) });
      cells.push(c);
    }
    grid.replaceChildren(...cells);
    months.replaceChildren(...lab.map(([c, m]) => el("span", { style: `grid-column:${c + 1} / span 3` }, m)));
    drawStrip();
  }
  const pick = (day, e) => { sel = day; grid.querySelectorAll(".sel").forEach((x) => x.classList.remove("sel")); grid.querySelector(`[data-day="${day}"]`)?.classList.add("sel"); drawStrip(); opts.onDay?.(day, counts.get(day) ?? 0, e); };
  grid.addEventListener("click", (e) => { const c = e.target.closest("[data-day]"); if (c) pick(c.dataset.day, e); });
  tip.bind(grid, "[data-day]", (c) => { const day = c.dataset.day, n = counts.get(day) ?? 0; return { title: longDay(day), rows: opts.tip?.(day, n) ?? [["Activity", n ? `${fmtN(n)} acts` : "no records"]] }; });
  root.select = (day) => { if (day) { const t = Date.parse(`${day}T00:00:00Z`); if (t > end || t < mondayOf(end) - 52 * 7 * DAYMS) { end = Math.min(Date.parse(`${last}T00:00:00Z`), Math.max(t, end)); draw(); } } pick(day, null); };
  draw();
  return root;
}
