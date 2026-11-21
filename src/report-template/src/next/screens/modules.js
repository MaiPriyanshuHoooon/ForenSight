// Modules overview: one tile for every module the operator selected, including one that found nothing, did not finish or did not run.
import { el, fmtN } from "../../modules/dom.js";
import { icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { reasonText, moduleState } from "../shell/names.js";
import { pageHead, chipRow, plural } from "../shell/ui.js";

export function mount(host, app) {
  const rows = app.shown.map((m) => {
    const subs = [...(app.index.get(m.Id) ?? [])], t = { low: 0, medium: 0, high: 0, critical: 0 };
    for (const [, b] of subs) for (const k of Object.keys(t)) t[k] += b[k];
    return { m, subs: subs.length, count: subs.reduce((a, [, b]) => a + (b.completeCount ?? b.count), 0), shown: subs.reduce((a, [, b]) => a + b.count, 0), t, state: m.NotRun ? "notrun" : m.IncompleteReason ? "incomplete" : subs.length ? "ok" : "empty" };
  });
  let f = "all";
  const n = (s) => rows.filter((r) => (s === "all" ? true : s === "attention" ? r.state !== "ok" : r.state === s)).length;
  const grid = el("div", { class: "vw-grid", style: "--min:300px" });
  const STATE = { ok: null, empty: ["No Artifacts", "No artifacts recorded. Scan Integrity lists what the module read."], incomplete: ["Completed with errors", null], notrun: ["Not run", null] };
  const emptyNote = (list) => el("div", { class: "card", style: "flex-basis:100%" }, [el("div", { class: "flex gap2", style: "align-items:center" }, [el("h3", { class: "t-headline" }, `${plural(list.length, "module")} with no artifacts`)]), el("p", { class: "t-footnote c-3", style: "margin:6px 0 10px" }, STATE.empty[1]),
    el("div", { class: "flex gap2", style: "flex-wrap:wrap" }, list.map((r) => el("a", { class: "chip", href: `#/m/${encodeURIComponent(r.m.Id)}` }, cleanText(r.m.DisplayName))))]);
  const draw = () => { const sel = rows.filter((r) => f === "all" || (f === "attention" ? r.state !== "ok" : r.state === f)), none = sel.filter((r) => r.state === "empty"); grid.replaceChildren(...sel.filter((r) => r.state !== "empty").map((r) => {
    const st = STATE[r.state];
    return el("a", { class: "card", href: `#/m/${encodeURIComponent(r.m.Id)}`, style: "display:block", "aria-label": `${r.m.DisplayName}: ${r.count} artifacts` }, [
      el("div", { class: "flex between", style: "gap:12px" }, [el("h3", { class: "t-headline" }, cleanText(r.m.DisplayName)), st ? el("span", { class: "chip", style: "color:var(--sev-medium)" }, [icon("alert"), st[0]]) : icon("chevron", "chev")]),
      el("div", { class: "stat", style: "margin-top:10px" }, [el("div", { class: "v" }, fmtN(r.count)), el("div", { class: "l" }, r.subs ? `${plural(r.subs, "artifact type")}${r.shown < r.count ? `, ${fmtN(r.shown)} in this report` : ""}` : "artifacts")]),
      r.t.critical || r.t.high || r.t.medium ? el("div", { class: "flex gap2", style: "margin-top:10px;flex-wrap:wrap" }, [["critical", r.t.critical], ["high", r.t.high], ["medium", r.t.medium]].filter(([, c]) => c).map(([k, c]) => el("span", { class: `sev ${k}` }, `${fmtN(c)} ${k[0].toUpperCase()}${k.slice(1)}`))) : null,
      r.m.IncompleteReason ? el("p", { class: "t-subhead c-2", style: "margin:10px 0 0" }, cleanText(reasonText(r.m))) : st?.[1] ? el("p", { class: "t-footnote c-3", style: "margin:10px 0 0" }, st[1]) : null]);
  }), ...(none.length ? [emptyNote(none)] : [])); };
  host.append(pageHead("Modules", `${plural(rows.filter((r) => !r.m.NotRun).length, "module")} ran.`),
    el("div", { class: "filters" }, chipRow([["all", "All", rows.length], ["attention", "Needs Attention", n("attention")], ["ok", "With Artifacts", n("ok")], ["empty", "No Artifacts", n("empty")]], () => f, (v) => { f = v; draw(); })), grid);
  draw();
  return {};
}
