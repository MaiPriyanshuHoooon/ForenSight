// Dashboard: verdict hero (computer scans) or device card (phones), stat tiles, then facts per module, severity mix and the footprint timeline.
import { el, fmtN, fmtDuration } from "../../modules/dom.js";
import { icon } from "../shell/icons.js";
import { mountVerdict } from "../dash/verdict.js";
import { rankedBarsCard, severityCard, footprintCard } from "../dash/charts.js";
import { subRoute } from "../shell/sidebar.js";

const tile = (v, l, sub, tone) => el("div", { class: "card stat span-3" }, [el("div", { class: "v", style: tone ? `color:${tone}` : "" }, String(v)), el("div", { class: "l" }, l), sub ? el("div", { class: "t-footnote c-3", style: "margin-top:4px" }, sub) : null]);
const section = (h, aside) => el("div", { class: "section-h" }, [el("h2", {}, h), aside ? el("span", { class: "aside" }, aside) : null]);

function deviceCard(app) {
  const src = app.meta.EvidenceSource ?? {}, phone = src.Kind === "iPhone";
  const kv = (k, v) => el("div", {}, [el("div", { class: "t-caption c-3" }, k), el("div", { class: "t-subhead mono", style: "word-break:break-all" }, v || "Not recorded")]);
  return el("section", { class: "card hero", "aria-label": "Device examined" }, el("div", { style: "display:grid;grid-template-columns:auto 1fr;gap:var(--s6);align-items:center" }, [
    el("div", { class: "sb-mark", style: "width:64px;height:64px;border-radius:18px" }, icon("scan")),
    el("div", {}, [el("div", { class: "flex gap3" }, [el("h2", { class: "t-title2", style: "margin:0" }, src.Model || (phone ? "iPhone" : "Android phone")), el("span", { class: "chip" }, `${src.ExtractionType || "Logical"} extraction`)]),
      el("div", { class: "grid", style: "margin-top:16px;gap:var(--s4)" }, [["OS", src.OsVersion], [phone ? "UDID" : "Serial", src.Identifier], ["Collected via", src.ConnectedVia], ["Manufacturer", src.Manufacturer]].map(([k, v]) => el("div", { class: "span-3" }, kv(k, v)))),
      el("button", { class: "btn primary", style: "margin-top:20px", onClick: () => app.go("#/device") }, ["Open the device summary", icon("chevron")])])]));
}

export function mount(host, app) {
  const meta = app.meta, S = app.summary;
  const elapsed = fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc), ms = Date.parse(meta.ScanEndUtc) - Date.parse(meta.ScanStartUtc);
  const items = typeof meta.ItemsProcessed === "number" ? meta.ItemsProcessed : null, hits = typeof meta.Hits === "number" ? meta.Hits : null;
  const rate = items != null && Number.isFinite(ms) && ms >= 1000 ? Math.round(items / (ms / 1000)) : null;
  const elev = app.footprint.filter((e) => e.Kind === "Elevation").length;

  const heroHost = el("div", {});
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Dashboard"), el("p", {}, app.isPhone ? "What was examined and what the scan found. Findings are in Correlation, the phone itself in Device summary." : "The verdict and what to do about it. Linked acts are in Correlation, time order in Story, device facts in Machine summary.")]),
      el("div", { class: "flex gap2" }, [elev > 0 ? el("span", { class: "chip" }, [icon("key"), `${fmtN(elev)} elevated action${elev === 1 ? "" : "s"}`]) : null, el("span", { class: "chip" }, [icon("shield"), `${fmtN(app.shown.length)} module${app.shown.length === 1 ? "" : "s"} ran`])])]),
    heroHost);
  if (app.isPhone) heroHost.appendChild(deviceCard(app));
  else {
    heroHost.appendChild(el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the triage verdict.")));
    Promise.all([app.verdict()]).then(([fact]) => { heroHost.replaceChildren(); mountVerdict(heroHost, app, fact, app.truncations); }).catch((e) => heroHost.replaceChildren(el("div", { class: "card" }, [el("h3", {}, "The verdict could not be read"), el("p", { class: "t-subhead c-2" }, "The correlation island failed to decode, so there is no verdict to show, not even a clean one."), el("p", { class: "mono t-footnote c-3" }, String(e?.message ?? e))])));
  }

  // modules that ran incomplete or not at all are said first, never shown as clean runs
  const warn = app.shown.filter((m) => m.IncompleteReason);
  if (warn.length) host.appendChild(el("div", { class: "card", style: "margin-top:20px;box-shadow:0 0 0 1px var(--sev-medium) inset" }, [el("h3", { class: "t-headline" }, `${warn.length} module${warn.length === 1 ? "" : "s"} did not finish cleanly`), ...warn.map((m) => el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, [el("b", {}, `${m.DisplayName}${m.NotRun ? " (not run)" : " (incomplete)"}: `), m.IncompleteReason]))]));

  host.append(section("The scan in numbers", "Counts measured during this run, not estimates"),
    el("div", { class: "grid" }, [
      tile(fmtN(S.totalCollected), "Facts collected", S.totalCollected !== S.totalFacts ? `${fmtN(S.totalFacts)} in this report` : null),
      tile(fmtN(S.subArtifactCount), "Sub-artifacts covered"),
      tile(items != null ? fmtN(items) : "Not recorded", "Items processed", rate != null ? `${fmtN(rate)} per second` : "Rate needs a run over 1 second"),
      tile(hits != null ? fmtN(hits) : "Not recorded", "Hits flagged", null, hits > 0 ? "var(--sev-high)" : null),
      tile(elapsed, "Elapsed"), tile(fmtN(app.footprint.length), "Footprint entries logged"), tile(fmtN(elev), "Elevation uses", elev ? "Each is listed in Scan integrity" : "The scan ran unelevated"),
      el("button", { class: "card span-3", style: "text-align:left", onClick: () => app.go("#/integrity") }, [el("div", { class: "t-headline" }, "Scan integrity"), el("div", { class: "t-subhead c-3", style: "margin-top:4px" }, "Footprint log, coverage and the honest disclosure"), el("span", { class: "link t-subhead", style: "display:inline-block;margin-top:10px" }, "Open")]),
    ]));

  const done = (b) => b.completeCount ?? b.count;
  const modRows = app.shown.map((m) => { const subs = [...(app.index.get(m.Id) ?? [])]; return { label: m.DisplayName, value: subs.reduce((n, [, b]) => n + done(b), 0), shown: subs.reduce((n, [, b]) => n + b.count, 0), route: subs.length ? `#/m/${encodeURIComponent(m.Id)}` : null }; }).filter((r) => r.value > 0).sort((a, b) => b.value - a.value);
  const subRows = app.shown.flatMap((m) => [...(app.index.get(m.Id) ?? [])].map(([sub, b]) => ({ label: S.subArtifactRows.find((r) => r.module === m.DisplayName && (r.subArtifact === sub || r.subArtifact === `${sub} (${m.DisplayName})`))?.subArtifact ?? sub, value: done(b), shown: b.count, module: m.DisplayName, route: subRoute(m.Id, sub) }))).filter((r) => r.value > 0).sort((a, b) => b.value - a.value);
  const sev = app.shown.map((m) => { const t = { low: 0, medium: 0, high: 0, critical: 0 }; for (const b of app.index.get(m.Id)?.values() ?? []) for (const k of Object.keys(t)) t[k] += b[k]; return { label: m.DisplayName, id: m.Id, ...t }; }).filter((r) => r.low + r.medium + r.high + r.critical > 0).sort((a, b) => (b.critical - a.critical) || (b.high - a.high) || (b.medium - a.medium));
  // Critical splits into encryption and live indicator only once facts are decoded
  const refine = async () => { const f = await app.allFacts(); const by = new Map(sev.map((r) => [r.id, r])); for (const x of f) { if (x.Severity !== "CriticalFde" && x.Severity !== "CriticalIoc") continue; const r = by.get(x.ModuleId); if (r) r[x.Severity === "CriticalFde" ? "fde" : "ioc"] = (r[x.Severity === "CriticalFde" ? "fde" : "ioc"] ?? 0) + 1; } };

  host.append(section("What was collected", "Select a bar to open it"),
    el("div", { class: "grid" }, [
      el("div", { class: "span-6" }, rankedBarsCard(app, { title: "Facts per module", sub: "Everything collected.", rows: modRows, empty: "No facts were collected this scan." })),
      el("div", { class: "span-6" }, severityCard(app, { byModule: sev, overall: S.severityCounts, refine })),
      el("div", { class: "span-12" }, rankedBarsCard(app, { title: "Facts per sub-artifact", sub: "The busiest artifacts first.", rows: subRows, hier: true, empty: "No facts were collected this scan." })),
    ]),
    section("What the tool did", "The footprint it leaves on the machine"),
    footprintCard(app),
    el("div", { class: "footline" }, [el("span", {}, [el("b", {}, fmtN(S.totalCollected)), " facts collected"]), el("span", {}, [el("b", {}, elapsed), " scan time"]), el("span", {}, [el("b", {}, fmtN(app.shown.length)), " modules"]), el("a", { class: "link", href: "#/integrity" }, "Open Scan integrity")]));
  return {};
}
