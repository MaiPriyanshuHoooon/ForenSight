// Dashboard: verdict hero, order of work, the critical items, what the tool did, and a one-line footnote of counts.
import { volumeLabel } from "../../modules/mac-volumes.js";
import { el, fmtN, fmtDuration } from "../../modules/dom.js";
import { buildStory, STAGES } from "../../modules/insight-story.js";
import { icon } from "../shell/icons.js";
import { tip, sevPill } from "../shell/kit.js";
import { cleanText } from "../shell/text.js";
import { footprintCard } from "../dash/charts.js";
import { buildVerdict } from "../dash/verdict.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildModel } from "./constellation-model.js";
import "./top.css";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const section = (h, aside) => el("div", { class: "section-h" }, [el("h2", {}, h), aside ? el("span", { class: "aside" }, aside) : null]);
const OS = { MacOS: "macOS", Windows: "Windows", Linux: "Linux" };
const fieldOf = (f, keys) => { for (const k of keys) { const v = f.Fields?.[k]; if (v != null && v !== "" && v !== "None") return String(v); } return ""; };

function deviceCard(app) {
  const src = app.meta.EvidenceSource ?? {}, phone = src.Kind === "iPhone";
  const kv = (k, v) => el("div", {}, [el("div", { class: "t-caption c-3" }, k), el("div", { class: "t-subhead mono", style: "word-break:break-all" }, v || "Not recorded")]);
  return el("section", { class: "card hero", "aria-label": "Device examined" }, el("div", { style: "display:grid;grid-template-columns:auto 1fr;gap:var(--s6);align-items:center" }, [
    el("div", { class: "sb-mark", style: "width:64px;height:64px;border-radius:18px" }, icon("scan")),
    el("div", {}, [el("div", { class: "flex gap3" }, [el("h2", { class: "t-title2", style: "margin:0;font-size:var(--fs-title2)" }, src.Model || (phone ? "iPhone" : "Android phone")), el("span", { class: "chip" }, `${src.ExtractionType || "Logical"} extraction`)]),
      el("div", { class: "grid", style: "margin-top:16px;gap:var(--s4)" }, [["OS", src.OsVersion], [phone ? "UDID" : "Serial", src.Identifier], ["Collected via", src.ConnectedVia], ["Manufacturer", src.Manufacturer]].map(([k, v]) => el("div", { class: "span-3" }, kv(k, v)))),
      el("button", { class: "btn primary", style: "margin-top:20px", onClick: () => app.go("#/device") }, ["Open the device summary", icon("chevron")])])]));
}

/** Rows for the critical card: every Critical encryption or live-indicator fact first, then High and Critical correlation findings. */
function criticalRows(app, facts, findings) {
  const rows = [];
  for (const f of facts) {
    if (f.Severity !== "CriticalFde" && f.Severity !== "CriticalIoc") continue;
    const fde = f.Severity === "CriticalFde";
    const title = fde ? `Full-disk encryption is active${fieldOf(f, ["volume"]) ? ` on ${volumeLabel(fieldOf(f, ["volume"]), app.meta?.HostOs)}` : ""}` : cleanText(f.SubArtifact);
    const line = fde ? [fieldOf(f, ["os_provider"]), fieldOf(f, ["method"])].filter(Boolean).join(" · ") : cleanText(fieldOf(f, ["process_name", "remote_address", "path", "matchedValue", "signature", "note"])).slice(0, 140);
    rows.push({ pill: sevPill("critical", fde ? "fde" : "ioc"), title, line, act: fde ? "Open details" : "Open record", go: () => app.openRecord(f, { title: f.SubArtifact }) });
  }
  const crit = rows.length;
  findings.filter((f) => RANK[f.tier] >= 2).sort((a, b) => RANK[b.tier] - RANK[a.tier] || (a.t0 ?? Infinity) - (b.t0 ?? Infinity)).forEach((f) => rows.push({ pill: sevPill(f.tier), title: cleanText(f.line), line: [STAGES[f.stage]?.[2] && f.stage, f.accounts.slice(0, 2).join(", ")].filter(Boolean).join(" · "), act: "Open finding", go: () => app.go(`#/correlation/${encodeURIComponent(f.id)}`) }));
  return { rows, crit };
}

function criticalCard(app, { rows, crit }) {
  const SHOW = 5, list = rows.slice(0, SHOW);
  return [section(crit ? "Critical items" : "Top findings", crit ? `${fmtN(crit)} live or active` : `${fmtN(rows.length)} scored High`),
    el("div", { class: "card", style: "padding:12px" }, [...list.map((r) => el("button", { type: "button", class: "crit", onClick: r.go }, [el("span", {}, r.pill), el("span", { style: "min-width:0" }, [el("span", { class: "t-body w6", style: "display:block" }, r.title), r.line ? el("span", { class: "t-subhead c-3 oneline", style: "display:block;margin-top:2px" }, r.line) : null]), el("span", { class: "link t-subhead" }, [r.act, " ", icon("chevron", "chev-inline")])])),
      rows.length > SHOW ? el("div", { style: "padding:8px 8px 4px" }, el("button", { class: "btn ghost", onClick: () => app.go("#/critical") }, [`Show all ${fmtN(rows.length)}`, icon("chevron")])) : null])];
}

/** Stacked severity bars per day, drag to zoom, click a day for Story. */
const compactN = (n) => (n >= 1e4 ? `${Math.round(n / 1e3)}k` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n));
/** A small static preview of the Constellation (categories with their modules and counts, no layout or physics) that opens it; in print it is one line. */
function exploreCard(app) {
  const m = buildModel(app); if (!m.hubs.length) return null;
  return el("a", { class: "card cx-card", href: "#/constellation", "aria-label": "Explore in Constellation: every investigator category and module at a glance" }, [
    el("div", { class: "cx-live" }, [
      el("div", { class: "cx-head" }, [el("h3", { class: "t-headline" }, "Explore in Constellation"), el("span", { class: "cx-go" }, ["Open", icon("chevron")])]),
      el("p", { class: "t-subhead c-2" }, "See every investigator category and its modules at a glance, then zoom into a category to reach its artifacts."),
      el("div", { class: "cx-prev" }, m.hubs.map((h) => el("div", { class: "cx-reg" }, [el("div", { class: "cx-rn" }, [icon(h.icon), el("b", {}, h.short ?? h.name)]), el("div", { class: "cx-mods" }, [...h.modules.slice(0, 3).map((mo) => el("span", { class: "cx-m" }, [el("i", { class: "cx-dot", style: mo.worst ? `background:var(--sev-${mo.worst})` : "" }), el("span", { class: "n" }, mo.name), el("em", { class: "num" }, compactN(mo.total))])), h.modules.length > 3 ? el("span", { class: "cx-m more" }, `+${h.modules.length - 3} more`) : null])]))),
    ]),
    el("p", { class: "cx-print-note" }, "Interactive Constellation view available in the HTML report."),
  ]);
}

export function mount(host, app) {
  const meta = app.meta, S = app.summary, stops = [];
  const elapsed = fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc);
  const items = typeof meta.ItemsProcessed === "number" ? meta.ItemsProcessed : null;
  const elev = app.footprint.filter((e) => e.Kind === "Elevation").length;
  const body = el("div", {});
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, el("h1", {}, "Dashboard")), el("div", { class: "flex gap2" }, [elev > 0 ? el("span", { class: "chip" }, [icon("key"), "Elevated scan"]) : null, el("span", { class: "chip" }, [icon("shield"), `${fmtN(app.shown.length)} module${app.shown.length === 1 ? "" : "s"} ran`])])]), body);

  // facts removed as system noise, read from the report's own footprint entry; absent means no figure is shown
  const noise = (() => { for (const e of app.footprint) { const m = e.ModuleId === "report" && /System-noise drop:\s*([\d,]+) fact/.exec(e.Detail ?? ""); if (m) return Number(m[1].replace(/,/g, "")); } return null; })();
  const kept = S.totalCollected, inReport = S.totalFacts, b = (n) => el("b", {}, fmtN(n));
  const foot = el("div", { class: "footline" }, [el("span", {}, [b(kept + (noise ?? 0)), " facts collected"]), noise ? el("span", {}, [b(noise), " system noise removed"]) : null, el("span", {}, [b(inReport), " in this report"]), items != null ? el("span", {}, [b(items), " items examined"]) : null, el("span", {}, [el("b", {}, elapsed), " scan time"]), el("span", {}, [b(app.shown.length), " modules"]), el("a", { class: "link", href: "#/integrity" }, "Open Scan integrity")]);

  // modules that ran incomplete or not at all are said first, never shown as clean runs
  const warn = app.shown.filter((m) => m.IncompleteReason);
  const warnCard = warn.length ? el("div", { class: "card wash-warn", style: "margin-bottom:20px" }, [el("h3", { class: "t-headline" }, `${warn.length} module${warn.length === 1 ? "" : "s"} did not finish cleanly`), ...warn.map((m) => el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, [el("b", {}, `${m.DisplayName}${m.NotRun ? " (not run)" : " (incomplete)"}: `), m.IncompleteReason]))]) : null;

  if (app.isPhone) { body.append(...[warnCard, deviceCard(app), foot].filter(Boolean)); return {}; }
  body.append(el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the triage verdict.")));
  let dead = false;
  Promise.all([app.verdict(), app.allFacts()]).then(([vf, facts]) => {
    if (dead) return;
    // the count the Correlation page shows: every linked finding (posture included), unlinked signals excluded
    const linked = facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding).filter((f) => f.rule !== "COR-UNLINKED-01").length;
    const findings = buildStory(facts), crit = criticalRows(app, facts, findings);
    const { hero, order } = buildVerdict(app, vf, app.truncations, { critical: crit.crit, findings: linked, os: OS[meta.HostOs] });
    const fp = app.footprint.length ? footprintCard(app) : null;
    body.replaceChildren(...[warnCard, hero, exploreCard(app), order ? section("Order of work") : null, order, ...(crit.rows.length ? criticalCard(app, crit) : []), fp ? section("What the tool did") : null, fp, foot].filter(Boolean));
  }).catch((e) => body.replaceChildren(el("div", { class: "card" }, [el("h3", {}, "The verdict could not be read"), el("p", { class: "t-subhead c-2" }, "The correlation island failed to decode, so there is no verdict to show, not even a clean one."), el("p", { class: "mono t-footnote c-3" }, String(e?.message ?? e))])));
  return { unmount() { dead = true; stops.forEach((s) => s()); } };
}
