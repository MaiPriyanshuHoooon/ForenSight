// Mounts the app frame (sidebar, toolbar, page) and returns the handles the router needs.
import { el, clear } from "../../modules/dom.js";
import { buildSidebar } from "./sidebar.js";
import { buildToolbar } from "./toolbar.js";

export function mountShell(root, app) {
  clear(root);
  const sb = buildSidebar(app);
  const page = el("div", { class: "page", id: "page", tabindex: "-1" });
  const main = el("main", { class: "main" }, [buildToolbar(app), page]);
  root.append(el("a", { href: "#page", class: "skip-link sr" }, "Skip to report content"), el("div", { class: "app" }, [sb.aside, main]));
  return { page, setActive: sb.setActive };
}
