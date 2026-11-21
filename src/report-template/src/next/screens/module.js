// Module page (#/m/<moduleId>): its sub-artifacts as tiles, a facts-per-artifact chart and its severity mix.
import { el, fmtN } from "../../modules/dom.js";
import { rankedBarsCard, severityCard } from "../dash/charts.js";
import { subRoute } from "../shell/sidebar.js";
import { pageHead, sectionH } from "../shell/ui.js";
import { displayName, moduleState, reasonText } from "../shell/names.js";

export function mount(host, app, { args }) {
  const id = decodeURIComponent(args[0] ?? ""), mod = app.modules.find((m) => m.Id === id);
  if (!mod) { host.append(pageHead("Module Not Found", `Module ${id} is not in this report.`)); return {}; }
  const subs = [...(app.index.get(id) ?? [])];
  host.append(pageHead(mod.DisplayName, subs.length ? `${subs.length} artifact type${subs.length === 1 ? "" : "s"} · ${fmtN(subs.reduce((a, [, b]) => a + b.count, 0))} artifacts` : "No artifacts recorded."));
  if (mod.IncompleteReason) host.append(el("div", { class: "card", style: "margin-bottom:20px" }, [el("h3", { class: "t-headline", style: "color:var(--sev-medium)" }, moduleState(mod)), el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, reasonText(mod))]));
  if (!subs.length) { if (!mod.IncompleteReason) host.append(el("p", { class: "t-subhead c-3", style: "max-width:70ch;margin:0" }, "No artifacts recorded. Scan Integrity lists what the module read.")); return {}; }
  host.append(el("div", { class: "vw-grid", style: "--min:230px" }, subs.map(([sub, b]) => el("a", { class: "card", href: subRoute(id, sub), style: "display:block" }, [el("div", { class: "t-subhead w6", title: sub, style: "overflow:hidden;text-overflow:ellipsis;white-space:nowrap" }, displayName(sub)), el("div", { class: "stat" }, el("div", { class: "v" }, fmtN(b.count))), b.critical || b.high || b.medium ? el("div", { class: "flex gap2", style: "margin-top:6px" }, [["critical", b.critical], ["high", b.high], ["medium", b.medium]].filter(([, n]) => n).map(([k, n]) => el("span", { class: `sev ${k}` }, `${fmtN(n)}`))) : null]))));
  const t = { low: 0, medium: 0, high: 0, critical: 0 };
  for (const [, b] of subs) for (const k of Object.keys(t)) t[k] += b[k];
  host.append(sectionH("Breakdown"), el("div", { class: "grid" }, [
    el("div", { class: "span-6" }, rankedBarsCard(app, { title: "Artifacts per Artifact Type", rows: subs.map(([s, b]) => ({ label: s, value: b.completeCount ?? b.count, shown: b.count, route: subRoute(id, s) })).sort((a, b) => b.value - a.value) })),
    el("div", { class: "span-6" }, severityCard(app, { byModule: [{ label: mod.DisplayName, id, ...t }], overall: [["Low", t.low], ["Medium", t.medium], ["High", t.high], ["Critical", t.critical]] }))]));
  return {};
}
