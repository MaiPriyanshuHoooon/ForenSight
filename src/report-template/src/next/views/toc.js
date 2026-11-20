// "On This Page" jump index for sub-artifact pages: built from the headings the mounted view draws, shown only when there are 3 or more, kept in step with redraws.
import { el } from "./ui.js";

const HEADINGS = ".sf-sec, .ss-rec-h, .pe-sec, .ex-zone, .vw-sec";
const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Returns { node, destroy }: node is the layout wrapper holding `stage` and the jump nav. */
export function withToc(stage) {
  const toc = el("nav", { class: "toc no-print", "aria-label": "On This Page", hidden: "" });
  const node = el("div", { class: "layout2 notoc" }, [el("div", { class: "layout2-main" }, [stage]), toc]);
  let sig = "", io = null, timer = 0, n = 0;
  const scan = () => {
    const hs = [...stage.querySelectorAll(HEADINGS)].map((h) => ({ h, label: (h.querySelector("h2, h3")?.textContent ?? h.textContent).trim() })).filter((x) => x.label);
    const next = hs.map((x) => x.label).join("\u0001");
    if (next === sig) return;
    sig = next; io?.disconnect();
    const show = hs.length >= 3; toc.hidden = !show; node.classList.toggle("notoc", !show);
    if (!show) return toc.replaceChildren();
    const links = hs.map((x, i) => { x.h.id = x.h.id || `sec-${n++}`; x.h.style.scrollMarginTop = "calc(var(--toolbar-h) + 24px)"; return el("a", { href: `#${x.h.id}`, "aria-current": String(i === 0), onClick: (e) => { e.preventDefault(); x.h.scrollIntoView({ behavior: reduced() ? "auto" : "smooth", block: "start" }); links.forEach((a) => a.setAttribute("aria-current", String(a === e.currentTarget))); } }, x.label); });
    toc.replaceChildren(el("h2", {}, "On This Page"), ...links);
    if (typeof IntersectionObserver === "function") {
      io = new IntersectionObserver((es) => es.forEach((en) => { if (en.isIntersecting) links.forEach((a) => a.setAttribute("aria-current", String(a.getAttribute("href") === `#${en.target.id}`))); }), { rootMargin: "-20% 0px -70% 0px" });
      hs.forEach((x) => io.observe(x.h));
    }
  };
  const mo = new MutationObserver(() => { clearTimeout(timer); timer = setTimeout(scan, 60); });
  mo.observe(stage, { childList: true, subtree: true });
  return { node, scan, destroy() { mo.disconnect(); io?.disconnect(); clearTimeout(timer); } };
}
