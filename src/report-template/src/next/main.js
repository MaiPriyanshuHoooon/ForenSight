// Entry for the redesigned report: decode the shell island, build `app`, mount the shell and router.
import "../fonts.css";
import "./styles/foundation.css";
import "./styles/theme-blue.css";
import "./styles/theme-more.css";
import "./styles/theme-paper.css";
import "./styles/screens.css";
import "./styles/shell.css";
import { el, clear } from "../modules/dom.js";
import { readInjectedData } from "../modules/data.js";
import { createApp } from "./app.js";
import { mountShell } from "./shell/shell.js";
import { startRouter } from "./router.js";
import { warmSearch } from "./screens/search.js";
import logoUrl from "../assets/forensight-mark.png";

function card(root, tone, title, text, detail) {
  clear(root);
  root.appendChild(el("div", { class: "page", style: "max-width:640px;margin:12vh auto" }, el("div", { class: "card" }, [
    el("h1", { class: "t-title3", style: tone ? `color:var(--sev-high)` : "" }, title), el("p", { class: "t-subhead c-2" }, text), detail ? el("p", { class: "mono t-footnote c-3" }, detail) : null,
  ])));
}

async function boot() {
  const link = document.createElement("link");
  link.rel = "icon"; link.type = "image/png"; link.href = logoUrl; document.head.appendChild(link);
  const root = document.getElementById("app");
  const shell = await readInjectedData();
  if (!shell) return card(root, false, "Template preview: no data injected", "The forensight-data script tag still holds its placeholder, so there is no scan to render.");
  try {
    const app = await createApp(shell);
    const host = mountShell(root, app);
    startRouter(host, app);
    app.pictures().catch(() => {}); // fills the Gallery sidebar entry once the facts are read
    warmSearch(app); // filter-search index + common terms built in the background after first paint
  } catch (error) {
    card(root, true, "This report could not be rendered", "The scan data is present in this file but the report failed to build from it, so nothing below can be read as a finding, not even an absence of one. The complete record is in facts.json beside this report.", String(error?.message ?? error));
  }
}
boot();
