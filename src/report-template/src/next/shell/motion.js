// Shared motion helpers. Every one lands on its end state at once under reduced motion, in a background tab, or when printing.
import { el } from "../../modules/dom.js";
import { icon } from "./icons.js";

export const reduced = () => globalThis.matchMedia?.("(prefers-reduced-motion: reduce)").matches ?? false;
const EASE = "cubic-bezier(.32,.72,0,1)";

/** Counts from 0 to a figure; a print started midway always gets the true figure. */
export function countUp(to, paint, D = 900) {
  if (reduced() || document.hidden || document.documentElement.dataset.printMode || !(to > 0)) return paint(to);
  let done = false; const t0 = performance.now();
  const end = () => { if (done) return; done = true; removeEventListener("beforeprint", end); paint(to); };
  const step = (t) => { if (done) return; const k = Math.max(0, (t - t0) / D); if (k >= 1) return end(); paint(to * (1 - 2 ** (-10 * k))); requestAnimationFrame(step); };
  addEventListener("beforeprint", end); setTimeout(end, D + 300); paint(0); requestAnimationFrame(step);
}

/** Content arrives from the side the reader is heading to: dir 1 = forward (from the right), -1 = back. */
export function slideIn(nodes, dir) {
  if (reduced()) return;
  for (const n of nodes) n?.animate?.([{ opacity: .3, transform: `translateX(${dir * 22}px)` }, { opacity: 1, transform: "none" }], { duration: 260, easing: EASE });
}

// What builds up when a module opens. ITEM: enters from the left, one after another. BAR: fills left to right. CHART: is drawn left to right. FIGURE: rolls up from 0.
const ITEM = [".page-head", ".vw-head", ".vw-viewbar", ".card", ".sect", ".kf-row", ".lens", ".cx-reg", ".row", ".frow", ".crow", ".krow", ".kv", ".ks-row", ".cited-row", ".bar-row", ".count-row>*", ".stage-grid>*", ".int-tiles>*", ".dz-tiles>*", ".story-strip>*", ".st-stats>*", ".st-row", ".vw-card", ".vw-row", ".av-row", ".tl-row", ".ex-row", ".pt-row", ".ec-card", ".filters>.chip", "tbody>tr", ".hg-cell", ".ct-row>.ct-tile", ".sf-tile", ".pe-card"].join();
const BAR = ".meter > i, .track > i, .dz-bar, .ev-mbar", CHART = ["svg.chart", "svg.ev-chart", "svg.av-svg", ".story-card svg[width]", ".acal-grid", ".hg-grid"].join(), FIGURE = ".v, .stat .n, .pip";
const STEP = 35, MOST = 24, OUT = "cubic-bezier(.2,.8,.2,1)";   // SANGRAH: 35 ms between items, .42 s to enter, .7 s to fill, .9 s to count

/** Builds a newly opened page up piece by piece, including parts that load late; stops for good at the reader's first press so later redraws stay still. Returns stop(). */
export function buildUp(page) {
  if (reduced() || document.hidden || document.documentElement.dataset.printMode) return () => {};
  const began = new WeakMap(), wait = new WeakMap(), kids = new WeakMap(), live = new Set();
  // a list redrawn midway (a table re-measuring itself) carries on where it was instead of starting again
  const since = (box) => { const now = performance.now(); if (!began.has(box)) began.set(box, now); return now - began.get(box); };
  const play = (n, frames, duration, delay) => { if (delay + duration <= 0) return; const a = n.animate(frames, { duration, delay, easing: OUT, fill: "backwards" }); live.add(a); a.onfinish = () => live.delete(a); };
  const base = (n) => { for (let p = n.parentElement; p && p !== page; p = p.parentElement) if (wait.has(p)) return wait.get(p); return 0; };
  const each = (root, sel, fn) => { if (root.matches(sel)) fn(root); root.querySelectorAll(sel).forEach(fn); };
  const item = (n) => {
    const box = n.parentElement; let order = kids.get(box);
    if (!order || !order.has(n)) kids.set(box, order = new Map([...box.children].filter((c) => c.matches(ITEM)).map((c, i) => [c, i])));
    const i = order.get(n), d = base(n) + Math.min(i, 12) * STEP; wait.set(n, d);
    if (i < MOST) play(n, { opacity: [0, 1], translate: ["-24px 6px", "0 0"] }, 420, d - since(box));
  };
  const fill = (n) => play(n, { clipPath: ["inset(0 100% 0 0)", "inset(0)"] }, 700, base(n) + 120 - since(n.parentElement));
  const roll = (n) => {
    const t = n.firstChild; if (n.childNodes.length !== 1 || t.nodeType !== 3 || !/^\d[\d,]*$/.test(t.nodeValue)) return;
    const text = t.nodeValue, to = Number(text.replace(/,/g, "")); let last = text;
    // writes the text node, never the element, and lets go if the page has changed it
    countUp(to, (v) => { if (t.nodeValue === last) t.nodeValue = last = v === to ? text : Math.round(v).toLocaleString("en-US"); });
  };
  const run = (root) => { each(root, ITEM, item); each(root, BAR, fill); each(root, CHART, fill); each(root, FIGURE, roll); };
  const mo = new MutationObserver((ms) => { for (const m of ms) for (const n of m.addedNodes) if (n.nodeType === 1 && n.isConnected) run(n); });
  const settle = () => { stop(); live.forEach((a) => a.finish()); };   // a print never catches a half-built page
  const stop = () => { mo.disconnect(); clearTimeout(end); removeEventListener("pointerdown", stop, true); removeEventListener("keydown", stop, true); removeEventListener("beforeprint", settle); };
  const end = setTimeout(stop, 5000);
  addEventListener("pointerdown", stop, true); addEventListener("keydown", stop, true); addEventListener("beforeprint", settle);
  mo.observe(page, { childList: true, subtree: true });
  return stop;
}

/** Runs `apply` (a synchronous theme change) and reveals the result as a circle growing from `from`. */
export function revealFrom(from, apply) {
  if (!document.startViewTransition || reduced()) return apply();
  const r = from.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2, R = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
  const t = document.startViewTransition(apply);
  t.ready.then(() => document.documentElement.animate({ clipPath: [`circle(0 at ${x}px ${y}px)`, `circle(${R}px at ${x}px ${y}px)`] }, { duration: 520, easing: "cubic-bezier(.4,0,.2,1)", pseudoElement: "::view-transition-new(root)" })).catch(() => {});
  t.finished.catch(() => {});
}

/** Copies text; resolves to whether the browser accepted it (file:// pages may refuse the async clipboard). */
export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* fall back to the selection copy */ }
  const t = el("textarea", { style: "position:fixed;opacity:0", readonly: "" }), back = document.activeElement; t.value = text; document.body.append(t); t.select();
  try { return document.execCommand("copy"); } catch { return false; } finally { t.remove(); back?.focus?.({ preventScroll: true }); }
}

/** A button answers for 1.4 s with a drawn tick (or a cross) and a word, then returns to its own label. */
export function confirmOn(btn, ok, text) {
  clearTimeout(btn._confirm?.timer);
  const keep = btn._confirm ?? { kids: [...btn.childNodes], label: btn.getAttribute("aria-label") };
  btn.replaceChildren(icon(ok ? "check" : "x", ok ? "tick" : ""), el("span", { role: "status" }, text)); btn.removeAttribute("aria-label");
  keep.timer = setTimeout(() => { btn.replaceChildren(...keep.kids); if (keep.label) btn.setAttribute("aria-label", keep.label); btn._confirm = null; }, 1400);
  btn._confirm = keep;
}

/** The waiting card: the words stay readable, quiet bars show that content is on its way. */
export const loading = (text) => el("div", { class: "card flat sk-card" }, [el("p", { class: "t-subhead c-3", style: "margin:0" }, text), ...[72, 94, 58].map((w) => el("i", { class: "sk", style: `width:${w}%`, "aria-hidden": "true" }))]);

/** A bar that fills with the real progress of a job: set(done, total, text). */
export function loadBar(text = "") {
  const fill = el("i", {}), label = el("p", { class: "t-subhead", style: "margin:0", "aria-live": "polite" }, text);
  const node = el("div", { class: "ld no-print" }, [label, el("div", { class: "ld-bar", "aria-hidden": "true" }, fill)]);
  return { node, set(done, total, t) { fill.style.width = `${total ? Math.min(100, (done / total) * 100) : 0}%`; if (t != null) label.textContent = t; } };
}
