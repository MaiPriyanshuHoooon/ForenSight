// Module page (#/m/<moduleId>): its sub-artifacts as tiles, a facts-per-artifact chart and its severity mix.
import { el, fmtN } from "../../modules/dom.js";
import { rankedBarsCard, severityCard } from "../dash/charts.js";
import { subRoute } from "../shell/sidebar.js";
import { pageHead, sectionH } from "../shell/ui.js";

export function mount(host, app, { args }) {
  const id = decodeURIComponent(args[0] ?? ""), mod = app.modules.find((m) => m.Id === id);
  if (!mod) { host.append(pageHead("Module not found", `No module named ${id} is in this report.`)); return {}; }
  const subs = [...(app.index.get(id) ?? [])];
  host.append(pageHead(mod.DisplayName, subs.length ? `${subs.length} sub-artifact${subs.length === 1 ? "" : "s"}, ${fmtN(subs.reduce((a, [, b]) => a + b.count, 0))} facts. Select one to open it.` : "This module is in the scan but holds no facts."));
  if (mod.IncompleteReason) host.append(el("div", { class: "card", style: "margin-bottom:20px;box-shadow:0 0 0 1px var(--sev-medium) inset" }, [el("h3", { class: "t-headline", style: "color:var(--sev-medium)" }, mod.NotRun ? "Not run" : "Incomplete"), el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, mod.IncompleteReason)]));
  if (!subs.length) { if (!mod.IncompleteReason) host.append(el("p", { class: "t-subhead c-3", style: "max-width:70ch;margin:0" }, "This module ran and collected nothing. An empty result and a broken collector look the same here; Scan integrity lists what it read and anything removed as system noise.")); return {}; }
  host.append(el("div", { class: "grid", style: "align-items:start" }, subs.map(([sub, b]) => el("a", { class: "card span-3", href: subRoute(id, sub), style: "display:block" }, [el("div", { class: "t-subhead w6", style: "overflow:hidden;text-overflow:ellipsis;white-space:nowrap" }, sub), el("div", { class: "stat" }, el("div", { class: "v" }, fmtN(b.count))), b.critical || b.high || b.medium ? el("div", { class: "flex gap2", style: "margin-top:6px" }, [["critical", b.critical], ["high", b.high], ["medium", b.medium]].filter(([, n]) => n).map(([k, n]) => el("span", { class: `sev ${k}` }, `${fmtN(n)}`))) : null]))));
  const t = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const [, b] of subs) for (const k of Object.keys(t)) t[k] += b[k];
  host.append(sectionH("Breakdown"), el("div", { class: "grid" }, [
    el("div", { class: "span-6" }, rankedBarsCard(app, { title: "Facts per sub-artifact", rows: subs.map(([s, b]) => ({ label: s, value: b.completeCount ?? b.count, shown: b.count, route: subRoute(id, s) })).sort((a, b) => b.value - a.value) })),
    el("div", { class: "span-6" }, severityCard(app, { byModule: [{ label: mod.DisplayName, id, ...t }], overall: [["Low", t.low], ["Medium", t.medium], ["High", t.high], ["Critical", t.critical]] }))]));
  return {};
}
