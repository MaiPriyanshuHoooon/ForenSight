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
  const step = (t) => { if (done) return; const k = Math.max(0, (t - t0) / D); if (k >= 1) return end(); paint(to * (1 - (1 - k) ** 3)); requestAnimationFrame(step); };
  addEventListener("beforeprint", end); setTimeout(end, D + 300); paint(0); requestAnimationFrame(step);
}

/** Content arrives from the side the reader is heading to: dir 1 = forward (from the right), -1 = back. */
export function slideIn(nodes, dir) {
  if (reduced()) return;
  for (const n of nodes) n?.animate?.([{ opacity: .3, transform: `translateX(${dir * 22}px)` }, { opacity: 1, transform: "none" }], { duration: 260, easing: EASE });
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
