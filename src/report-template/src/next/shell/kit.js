// Shared floating surfaces from the mockups' shell.js: tooltip, popover menu, detail sheet. Content is DOM nodes or specs, never HTML strings.
import { el } from "../../modules/dom.js";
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
