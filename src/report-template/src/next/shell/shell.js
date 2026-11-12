// Mounts the app frame (sidebar, toolbar, page) and returns the handles the router needs.
import { el, clear } from "../../modules/dom.js";
import { buildSidebar } from "./sidebar.js";
import { buildToolbar } from "./toolbar.js";

// Root guard: a click that re-renders in place (View more, Show all, a toggle) must never leave the reader at the top of the page.
function guardScroll() {
  document.addEventListener("click", (e) => {
    if (!e.target.closest?.(".page") || e.target.closest("a[href]")) return;
    const y = scrollY, h = location.hash;
    if (y < 120) return;
    const check = () => { if (location.hash === h && scrollY < 2 && y >= 120) scrollTo(0, y); };
    requestAnimationFrame(() => { check(); requestAnimationFrame(check); }); setTimeout(check, 120); setTimeout(check, 400);
  }, true);
}

export function mountShell(root, app) {
  guardScroll();
  clear(root);
  const sb = buildSidebar(app);
  const page = el("div", { class: "page", id: "page", tabindex: "-1" });
  const main = el("main", { class: "main" }, [buildToolbar(app), page]);
  root.append(el("a", { href: "#page", class: "skip-link sr" }, "Skip to report content"), el("div", { class: "app" }, [sb.aside, main]));
  return { page, setActive: sb.setActive };
}
