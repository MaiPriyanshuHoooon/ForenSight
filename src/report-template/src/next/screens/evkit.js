// Shared helpers for the evidence screens (C): icons, SVG builder, severity pill, tooltip, zoomable viz card. No innerHTML.
import { el, clear } from "../../modules/dom.js";
import { severityTier } from "../../modules/theme.js";
import "./evidence.css";
import { bindPick } from "../shell/pick.js";

export { el, clear };
export { cleanText as ct } from "../shell/text.js";
export { fieldLabelFor as lbl, fieldValueFor as val } from "../../modules/field-labels.js";
const NS = "http://www.w3.org/2000/svg";

const ICONS = {
  search: "M11 19a8 8 0 1 1 0-16 8 8 0 0 1 0 16zM21 21l-4.3-4.3",
  close: "M6 6l12 12M18 6L6 18",
  plus: "M12 5v14M5 12h14",
  minus: "M5 12h14",
  reset: "M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5",
  expand: "M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7",
  chev: "M9 6l6 6-6 6",
  chevD: "M6 9l6 6 6-6",
  lock: "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z",
  target: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 12h.01",
  user: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21c0-4 3.6-6 8-6s8 2 8 6",
  check: "M5 12l5 5 9-9",
  warn: "M12 3l10 18H2zM12 10v5M12 18h.01",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  phone: "M8 3h8v18H8zM11 18h2",
  download: "M12 3v12m0 0l-4-4m4 4l4-4M4 21h16",
};
export function ico(name, size = 15) {
  const s = document.createElementNS(NS, "svg");
  for (const [k, v] of Object.entries({ viewBox: "0 0 24 24", width: size, height: size, fill: "none", stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" })) s.setAttribute(k, v);
  const p = document.createElementNS(NS, "path");
  p.setAttribute("d", ICONS[name] ?? ICONS.info);
  s.appendChild(p);
  return s;
}

/** SVG element builder: attrs with `var(` in fill/stroke go through style so CSS variables resolve; string kids become text. */
export function S(tag, attrs = {}, kids = []) {
  const n = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "style") n.style.cssText += v;
    else if ((k === "fill" || k === "stroke") && String(v).includes("var(")) n.style.setProperty(k, v);
    else if (k.startsWith("on") && typeof v === "function") n.addEventListener(k.slice(2).toLowerCase(), v);
    else n.setAttribute(k, v);
  }
  for (const c of [].concat(kids)) if (c != null && c !== false) n.appendChild(typeof c === "object" ? c : document.createTextNode(String(c)));
  return n;
}

export const cssv = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
export const SEV = { low: "var(--sev-low)", medium: "var(--sev-medium)", high: "var(--sev-high)", critical: "var(--sev-critical)" };
export const TIER_LABEL = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
export const TIER_RANK = { low: 0, medium: 1, high: 2, critical: 3 };

/** Severity pill. Critical splits: encryption = solid + lock, live indicator = outlined + target; same red. */
export function sevPill(tierOrFact, long = false) {
  const fact = typeof tierOrFact === "object" ? tierOrFact : null;
  const tier = fact ? severityTier(fact) : tierOrFact;
  const cls = ["sev", tier];
  let icon = null, text = TIER_LABEL[tier] ?? "Low";
  if (fact?.Severity === "CriticalFde") { cls.push("fde"); icon = ico("lock", 12); if (long) text = "Critical · encryption"; }
  else if (fact?.Severity === "CriticalIoc") { cls.push("ioc"); icon = ico("target", 12); if (long) text = "Critical · live indicator"; }
  return el("span", { class: cls.join(" ") }, [icon, text]);
}

/** Segmented control: items [{key,label,n}]. */
export function seg(items, value, onChange, aria) {
  const btns = items.map((it) => {
    const b = el("button", { type: "button", "aria-pressed": String(it.key === value), onClick: () => { set(it.key); onChange(it.key); } },
      [it.dot ? el("i", { class: `sevdot ${it.dot}`, "aria-hidden": "true" }) : null, it.label, it.n != null ? el("span", { class: "n" }, typeof it.n === "number" ? fmt(it.n) : String(it.n)) : null]);
    return [it.key, b];
  });
  const set = (k) => btns.forEach(([key, b]) => b.setAttribute("aria-pressed", String(key === k)));
  return { node: el("div", { class: "seg", role: "group", "aria-label": aria }, btns.map(([, b]) => b)), set };
}
/** Toggle chip. */
export const pickChip = (label, set, value, onChange, n, all) => bindPick(chip(label, set.has(value), () => {}, n), set, value, onChange, all);
export function chip(label, pressed, onClick, n) {
  const b = el("button", { type: "button", class: "chip", "aria-pressed": String(!!pressed), onClick: () => { const on = b.getAttribute("aria-pressed") !== "true"; b.setAttribute("aria-pressed", String(on)); onClick(on); } },
    [label, n != null ? el("span", { class: "n c-3" }, typeof n === "number" ? fmt(n) : String(n)) : null]);
  return b;
}
export const btn = (label, icon, onClick, cls = "") => el("button", { type: "button", class: `btn ${cls}`, onClick }, [icon ? ico(icon) : null, label]);

// ---- tooltip: one fixed panel that follows the pointer ----
let tipNode = null;
const tipEl = () => (tipNode ??= document.body.appendChild(el("div", { class: "ev-tip", role: "tooltip", hidden: "" })));
/** rows are [label, value] pairs (empty values skipped); optional colour tints the title. */
export function tipShow(e, title, rows = [], color) {
  const t = tipEl();
  const head = el("div", { class: "tt" }, title);
  if (color) head.style.color = color;
  t.replaceChildren(head, ...rows.filter(([, v]) => v != null && v !== "").map(([k, v]) => el("div", { class: "tl" }, [el("span", {}, k), el("b", {}, String(v))])));
  t.hidden = false;
  const r = t.getBoundingClientRect();
  t.style.left = `${Math.max(8, Math.min(e.clientX + 16, innerWidth - r.width - 8))}px`;
  t.style.top = `${e.clientY + 20 + r.height > innerHeight ? Math.max(8, e.clientY - r.height - 12) : e.clientY + 20}px`;
}
export const tipHide = () => { if (tipNode) tipNode.hidden = true; };
/** Hover + keyboard-focus tooltip; fn() returns [title, rows, color]. */
export function tipBind(node, fn) {
  node.addEventListener("pointermove", (e) => { const [t, r, c] = fn(); tipShow(e, t, r, c); });
  node.addEventListener("pointerleave", tipHide);
  node.addEventListener("focus", () => { const b = node.getBoundingClientRect(), [t, r, c] = fn(); tipShow({ clientX: b.left, clientY: b.bottom - 14 }, t, r, c); });
  node.addEventListener("blur", tipHide);
}

// ---- zoom + drag-pan for an SVG (viewBox + data-w/data-h) inside a scrolling wrapper ----
export function svgZoom(wrap, svg, { min = 0.3, max = 4 } = {}) {
  let z = 1, fit = 1;
  const apply = () => { svg.setAttribute("width", +svg.dataset.w * z); svg.setAttribute("height", +svg.dataset.h * z); };
  const zoomAt = (f, cx, cy) => {
    const r = wrap.getBoundingClientRect(), sx = cx == null ? r.width / 2 : cx - r.left, sy = cy == null ? r.height / 2 : cy - r.top;
    const px = (wrap.scrollLeft + sx) / z, py = (wrap.scrollTop + sy) / z;
    z = Math.max(min, Math.min(max, z * f));
    apply();
    wrap.scrollLeft = px * z - sx; wrap.scrollTop = py * z - sy;
  };
  wrap.addEventListener("wheel", (e) => { if (!e.ctrlKey) return; e.preventDefault(); zoomAt(Math.min(1.5, Math.max(0.67, Math.exp(-e.deltaY * 0.01))), e.clientX, e.clientY); }, { passive: false });
  let pan = null;
  wrap.addEventListener("pointerdown", (e) => { if (e.button !== 0 || e.target.closest?.("[data-hit]")) return; pan = { x: e.clientX, y: e.clientY, l: wrap.scrollLeft, t: wrap.scrollTop }; wrap.setPointerCapture?.(e.pointerId); wrap.classList.add("ev-panning"); });
  wrap.addEventListener("pointermove", (e) => { if (pan) { wrap.scrollLeft = pan.l - (e.clientX - pan.x); wrap.scrollTop = pan.t - (e.clientY - pan.y); } });
  const end = () => { pan = null; wrap.classList.remove("ev-panning"); };
  wrap.addEventListener("pointerup", end); wrap.addEventListener("pointercancel", end);
  return {
    zoom: (f) => zoomAt(f),
    // fit-to-wrapper (never enlarges past maxZoom); call after each redraw
    refit(maxZoom = 1) { const cw = wrap.clientWidth - 4, ch = wrap.clientHeight - 4; fit = cw > 0 && ch > 0 ? Math.min(maxZoom, cw / +svg.dataset.w, ch / +svg.dataset.h) : 1; z = fit; apply(); wrap.scrollTo(0, 0); },
    reset() { z = fit; apply(); wrap.scrollTo(0, 0); },
    level: () => z,
    set(zoom) { z = zoom; apply(); },
  };
}

// ---- viz card: title, zoom in/out/reset/expand tools, optional control row, body ----
let scrim = null;
/** o: { title, sub, ctrl: Node[], onZoom(f), onReset(), onExpand(bool), cls, extraTools: Node[] } -> { node, body, tools } */
export function vizCard(o) {
  const body = el("div", { class: `ev-body ${o.bodyCls ?? ""}` });
  const mk = (icon, label, fn) => el("button", { type: "button", "aria-label": label, title: label, onClick: fn }, [ico(icon)]);
  const bExpand = mk("expand", "Expand to full screen", () => toggle());
  const tools = el("div", { class: "viz-tools no-print" }, [...(o.extraTools ?? []), o.onZoom ? mk("plus", "Zoom in", () => o.onZoom(1.25)) : null, o.onZoom ? mk("minus", "Zoom out", () => o.onZoom(0.8)) : null, o.onReset ? mk("reset", "Reset view", () => o.onReset()) : null, bExpand]);
  const node = el("section", { class: `card ev-viz ${o.cls ?? ""}` }, [
    el("div", { class: "card-head" }, [el("div", {}, [el("h3", {}, o.title), o.sub ? el("p", { class: "sub" }, o.sub) : null]), tools]),
    o.ctrl?.length ? el("div", { class: "ev-ctrl" }, o.ctrl) : null,
    body,
  ]);
  let home = null, open = false;
  function toggle(force) {
    const want = force ?? !open;
    if (want === open) return;
    open = want;
    if (open) {
      home = document.createComment("viz");
      node.replaceWith(home);
      scrim ??= el("div", { class: "ev-scrim" });
      document.body.append(scrim, node);
      scrim.onclick = () => toggle(false);
      node.classList.add("ev-expanded");
      document.addEventListener("keydown", esc);
    } else {
      node.classList.remove("ev-expanded");
      home.replaceWith(node);
      scrim?.remove();
      document.removeEventListener("keydown", esc);
    }
    bExpand.setAttribute("aria-pressed", String(open)); bExpand.replaceChildren(ico(open ? "close" : "expand")); bExpand.setAttribute("aria-label", open ? "Close expanded view" : "Expand to full screen");
    requestAnimationFrame(() => { o.onExpand?.(open); window.dispatchEvent(new Event("resize")); });
  }
  const esc = (e) => { if (e.key === "Escape") toggle(false); };
  return { node, body, toggle, isOpen: () => open };
}

/** Resolved rgb() of a CSS colour variable (canvas cannot read var() or color-mix); cached briefly. */
let probe = null; const rgbCache = new Map(); let rgbAt = 0;
export function rgbVar(name) {
  const now = performance.now();
  if (now - rgbAt > 400) { rgbCache.clear(); rgbAt = now; }
  if (!rgbCache.has(name)) { probe ??= document.body.appendChild(el("span", { style: "display:none" })); probe.style.color = `var(${name})`; rgbCache.set(name, getComputedStyle(probe).color); }
  return rgbCache.get(name);
}
/** Categorical series colours, derived from theme tokens (see evidence.css). */
export const SERIES = ["--ev-s1", "--ev-s2", "--ev-s3", "--ev-s4", "--ev-s5", "--ev-s6"];

/** A zoomable SVG chart card: draw(W, card) returns an svg (width/height set); redraws on expand. */
export function svgCard(o) {
  let z = null;
  const card = vizCard({ title: o.title, sub: o.sub, ctrl: o.ctrl, bodyCls: `panable${o.limit ? " limit" : ""}`, onZoom: (f) => z?.zoom(f), onReset: () => z?.reset(), onExpand: () => card.draw() });
  card.draw = () => {
    clear(card.body);
    const cs = getComputedStyle(card.body), W = Math.max(480, (card.body.clientWidth || 940) - 8 - (parseFloat(cs.paddingLeft) || 0) - (parseFloat(cs.paddingRight) || 0));   // the panel pads its chart
    const svg = o.draw(W, card);
    if (!svg) { if (o.empty) card.body.appendChild(el("p", { class: "t-subhead c-3", style: "padding:var(--s4)" }, o.empty)); return; }
    svg.dataset.w = svg.getAttribute("width"); svg.dataset.h = svg.getAttribute("height");
    svg.setAttribute("viewBox", `0 0 ${svg.dataset.w} ${svg.dataset.h}`);
    card.body.appendChild(svg);
    z = svgZoom(card.body, svg);
  };
  return card;
}

// ---- small helpers ----
export const fmt = (n) => Number(n).toLocaleString("en-US");
export const plural = (n, one, many = `${one}s`) => `${fmt(n)} ${n === 1 ? one : many}`;
export const emptyState = (text, sub) => el("div", { class: "card empty" }, [el("div", {}, text), sub ? el("p", { class: "t-subhead c-3", style: "margin:8px auto 0;max-width:62ch" }, sub) : null]);
/** Native date input for a YYYY-MM-DD value. */
export const dateInput = (label, value, min, max, onChange) => el("label", { class: "ev-date" }, [label, el("input", { type: "date", min, max, value, onChange: (e) => { if (e.target.value) onChange(e.target.value); } })]);
export function download(name, text, mime) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.body.appendChild(el("a", { href: url, download: name }));
  a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 0);
}
