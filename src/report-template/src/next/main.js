// Entry for the redesigned report: decode the shell island, build `app`, mount the shell and router.
import "../fonts.css";
import "./styles/foundation.css";
import "./styles/theme-blue.css";
import "./styles/theme-more.css";
import "./styles/theme-paper.css";
import "./styles/screens.css";
import "./styles/shell.css";
import "./styles/motion.css";
import { el, clear } from "../modules/dom.js";
import { readInjectedData } from "../modules/data.js";
import { createApp } from "./app.js";
import { mountShell } from "./shell/shell.js";
import { startRouter } from "./router.js";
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
  if (!shell) return card(root, false, "No scan data in this file", "The report template has no scan data. Generate a report from a completed scan.");
  try {
    const app = await createApp(shell);
    const host = mountShell(root, app);
    startRouter(host, app);
    requestAnimationFrame(() => setTimeout(() => app.pictures().catch(() => {}), 0)); // fills the Gallery sidebar entry after first paint
  } catch (error) {
    card(root, true, "Unable to load this report", "The report data is damaged. The full record is in facts.json.", String(error?.message ?? error));
  }
}
boot();
