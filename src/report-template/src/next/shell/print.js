// Print and PDF exhibits (evidentiary): "page" prints what is on screen; "summary" builds every headline screen; "complete" adds every sub-artifact page.
// The mode is published as data-print-mode on <html> so views can expand their own rows for print. Every exhibit that omits rows cites facts.json and its SHA-256.
import { el, fmtN } from "../../modules/dom.js";
import { estimateCompletePageCount } from "../../modules/print-modes.js";
import { subRoute } from "./sidebar.js";
import { viewExport } from "./viewexport.js";
import { SCREEN_NAMES, displayName } from "./names.js";

const screens = import.meta.glob("../screens/*.js");
const pageMods = import.meta.glob("../views/page.js");

export const completePages = (app) => estimateCompletePageCount(app.summary.totalFacts);

function stamp(app, mode) {
  const md = app.meta, total = md.FactsFileFactCount ?? 0, sha = md.FactsFileSha256;
  const lines = [
    el("p", { class: "print-stamp-title", style: "font-weight:700" }, mode === "page" ? "PARTIAL EXHIBIT: one screen" : "SUMMARY EXHIBIT: totals per artifact type, individual artifacts omitted"),
    el("p", {}, mode === "page" ? "This document reproduces one screen of the report with its filters as shown. It is a subset of the record." : "This document reproduces each screen's summary: counts, breakdowns and the highest severity. Individual artifacts are not reproduced."),
    el("p", {}, total > 0 ? `The complete record is ${fmtN(total)} ${total === 1 ? "artifact" : "artifacts"} in facts.json, saved beside this report.` : "The complete record is in facts.json, saved beside this report."),
    sha ? el("p", {}, ["facts.json SHA-256: ", el("span", { class: "mono" }, sha)]) : el("p", {}, "facts.json could not be hashed when this report was generated, so no SHA-256 is cited. See the Scan Activity Log."),
  ];
  // a filtered exhibit states the filter and row count in force, like main's print-modes filterStamp
  const status = document.querySelector("#page .vw-status")?.textContent?.trim(), v = viewExport.cur;
  if (mode === "page" && (status || v)) lines.splice(2, 0, el("p", { style: "font-weight:600" }, `Filter applied: ${v?.label ? `${displayName(v.label)}, ` : ""}${status ? `showing ${status}` : `${fmtN(v.rows())} ${v.rows() === 1 ? "row" : "rows"} shown`}`));
  return el("div", { class: "print-stamp card", style: "margin-bottom:16px" }, lines);
}

function progress() {
  const t = el("div", { class: "no-print", style: "position:fixed;z-index:90;left:50%;bottom:28px;transform:translateX(-50%);padding:12px 20px;border-radius:var(--r-pill);background:var(--mat-pop);box-shadow:var(--shadow-pop);font-size:var(--fs-subhead)", role: "status" }, "Preparing exhibit…");
  document.body.appendChild(t);
  return { set: (s) => { t.textContent = s; }, done: () => t.remove() };
}

export async function printExhibit(app, mode) {
  const root = document.documentElement;
  if (mode === "page") {
    const st = stamp(app, "page"); st.classList.add("print-only");
    document.getElementById("page")?.prepend(st);
    root.dataset.printMode = "page";
    const done = () => { st.remove(); delete root.dataset.printMode; window.removeEventListener("afterprint", done); };
    window.addEventListener("afterprint", done); window.print(); setTimeout(done, 1000);
    return;
  }
  const prog = progress(), unmounts = [];
  const pr = el("div", { id: "print-root", class: "print-only-root" });
  document.body.appendChild(pr);
  const section = async (title, mounter) => {
    const host = el("div", { class: "page print-section", style: "break-before:page" });
    pr.appendChild(host);
    try { const out = await mounter(host); if (out?.unmount) unmounts.push(out.unmount); } catch (e) { host.appendChild(el("p", { class: "mono" }, `Unable to build ${title}. ${e?.message ?? e}`)); }
  };
  pr.appendChild(el("div", { class: "page" }, [el("h1", {}, `ForenSight Triage Report${app.meta.CaseNumber ? `, Case ${app.meta.CaseNumber}` : ""}`), mode === "complete" ? null : stamp(app, mode)].filter(Boolean))); // the complete record carries no omission stamp, as main
  root.dataset.printMode = mode;
  const names = app.isPhone ? ["dashboard", "correlation", "device", "modules", "critical", "malware", "keys", "integrity"] : ["dashboard", "correlation", "story", "machine", "activity", "modules", "critical", "malware", "keys", "integrity"];
  let i = 0;
  for (const n of names) { prog.set(`Preparing exhibit: ${SCREEN_NAMES[n] ?? n} (${++i} of ${names.length})`); const l = screens[`../screens/${n}.js`]; if (l) await section(SCREEN_NAMES[n] ?? n, async (h) => (await l()).mount(h, app, { args: [] })); }
  if (mode === "complete" && pageMods["../views/page.js"]) {
    const page = await pageMods["../views/page.js"]();
    const items = app.shown.flatMap((m) => [...(app.index.get(m.Id)?.keys() ?? [])].map((sub) => [m.Id, sub]));
    let k = 0;
    for (const [id, sub] of items) { prog.set(`Preparing exhibit: artifact type ${++k} of ${items.length}`); await section(displayName(sub), (h) => page.mountSubArtifact(h, app, id, sub)); }
  }
  await new Promise((r) => setTimeout(r, 800));
  prog.done();
  const cleanup = () => { pr.remove(); unmounts.forEach((u) => u()); delete root.dataset.printMode; window.removeEventListener("afterprint", cleanup); };
  window.addEventListener("afterprint", cleanup);
  window.print();
  setTimeout(() => { if (!document.hidden) cleanup(); }, 2000);
}

// A print that did not come from the Export menu has no mode set: stamp it partial (the page's own tables and findings expand themselves on beforeprint).
export function installNativePrint(app) {
  let st = null;
  window.addEventListener("beforeprint", () => {
    if (document.documentElement.dataset.printMode) return;
    st = stamp(app, "page"); st.classList.add("print-only");
    document.getElementById("page")?.prepend(st);
  });
  window.addEventListener("afterprint", () => { st?.remove(); st = null; });
  // Ctrl/Cmd+P is the complete record, as main's native print was; the browser's menu print falls back to the stamped page
  window.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "p") { e.preventDefault(); printExhibit(app, "complete"); }
  });
}
void subRoute;
