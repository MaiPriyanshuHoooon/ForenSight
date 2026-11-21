// Scan Integrity: the evidentiary page. Metadata, hashes, modules run, settings and the Scan Activity Log with its full count.
import { el, clear, fmt } from "./evkit.js";
import { tip } from "../shell/kit.js";
import { footprintCard } from "../dash/charts.js";
import { fmtDateTimeUtc, fmtDuration, fmtInstantZone, displayZoneName, hasDisplayZone, isUtcDisplayZone } from "../../modules/dom.js";
import { foldFootprint } from "../../modules/mac-volumes.js";
import { countFootprintByKind, modulesRan, fpKindName, fpSummary } from "../../modules/data.js";
import { moduleState, reasonText, moduleLabel, scrubModuleIds } from "../shell/names.js";

const kindName = fpKindName;
const kv = (k, v) => el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v mono", style: "word-break:break-word;min-width:0" }, v ?? "—")]);
const card = (title, kids, sub) => el("section", { class: "card" }, [el("div", { class: "card-head" }, [el("div", {}, [el("h3", {}, title), sub ? el("p", { class: "sub" }, sub) : null])]), ...[].concat(kids)]);
const para = (t) => el("p", { class: "int-note" }, t);

function metadata(meta, mods) {
  const ran = modulesRan(meta), notRun = mods.filter((m) => m.NotRun).length, partial = mods.filter((m) => !m.NotRun && m.IncompleteReason).length;
  return card("Scan Metadata", el("div", { class: "int-grid" }, [
    el("div", {}, [kv("Software Version", meta.ToolVersion), kv("Installed Version", meta.InstalledVersion), kv("Update Status", meta.VersionPointerState), kv("Case Number", meta.CaseNumber),
      meta.DisplayTimeZone ? kv("Report Time Zone", hasDisplayZone() ? displayZoneName() : `${meta.DisplayTimeZone} is not available in this browser. Times are shown in UTC.`) : null,
      kv("Operating System", meta.HostOs), kv("Privilege Level", meta.PrivilegeLevel)]),
    el("div", {}, [kv("Scan Start (UTC)", fmtDateTimeUtc(meta.ScanStartUtc)), hasDisplayZone() && !isUtcDisplayZone() ? kv(`Scan Start (${meta.DisplayTimeZone})`, fmtInstantZone(meta.ScanStartUtc)) : null,
      kv("Scan End (UTC)", fmtDateTimeUtc(meta.ScanEndUtc)), kv("Duration", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)), kv("Target Scanned", meta.TargetPath), kv("Scan Template", meta.ScanTemplateId ?? "None (modules selected individually)"),
      kv("Items Processed", meta.ItemsProcessed == null ? null : fmt(meta.ItemsProcessed)), kv("Modules Run", String(ran)), partial ? kv("Modules Completed With Errors", String(partial)) : null, notRun > 0 ? kv("Modules Not Run", String(notRun)) : null]),
  ]));
}

function hashes(meta) {
  const manifest = meta.HashManifestFile;
  return card("Hashes and Output Files", [
    el("div", { class: "int-grid" }, [el("div", {}, [kv("facts.json SHA-256", meta.FactsFileSha256), kv("Artifacts in facts.json", meta.FactsFileFactCount == null ? null : fmt(meta.FactsFileFactCount))]), el("div", {}, [kv("Case Database", meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} (${fmt(Number(meta.CaseDatabaseBytes ?? 0))} bytes)` : "None"), kv("Hash Manifest", manifest ?? "None")])]),
    para(meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} is a SQLite copy of the artifacts in facts.json, saved in this report folder only. The scan's working store was held in memory and discarded.` : "No case database recorded. facts.json is the complete record."),
    manifest ? para(`${manifest} lists the SHA-256 of every other file in this report folder. It is written after this report, so this report cannot confirm it exists. A file that could not be hashed is listed as "UNREADABLE" with the reason. To verify the folder, run this from inside it:`) : para("No hash manifest recorded."),
    manifest ? el("p", { class: "mono t-subhead", style: "margin:8px 0" }, `shasum -a 256 -c ${manifest}`) : null,
    manifest ? para(`Linux: sha256sum -c ${manifest}. Windows PowerShell: compare Get-FileHash -Algorithm SHA256 <file> with the line for that file.`) : null,
  ]);
}

function modulesCard(mods, app) {
  const state = (m) => [moduleState(m), m.NotRun || m.IncompleteReason ? "inert" : "on"];
  const detail = (m) => (m.NotRun ? (m.IncompleteReason ? reasonText(m) : "Not applicable on this host or not licensed.") : m.IncompleteReason ? reasonText(m) : m.IsAnalyzer ? "Analyser" : "");
  const hasDetail = mods.some((m) => detail(m)); // an all-empty Reason column is dropped
  const rows = mods.map((m) => { const [t, c] = state(m); return el("tr", {}, [el("td", {}, moduleLabel(m.Id)), el("td", {}, el("span", { class: `state-pill ${c}` }, t)), hasDetail ? el("td", { class: "c-2", style: "word-break:break-word" }, detail(m)) : null]); });
  return card("Modules", [para("Modules selected for this scan, with end state and reason. Results from a module that did not complete are partial."), el("div", { class: "cor-tscroll flat", style: "margin-top:var(--s3)" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Module", "State", ...(hasDetail ? ["Reason"] : [])].map((h) => el("th", {}, h)))), el("tbody", {}, rows)]))]);
}

function settingsCard(meta) {
  const s = Array.isArray(meta.Settings) ? meta.Settings : [];
  const body = s.length === 0 ? el("p", { class: "tone-warn t-subhead" }, "No scan settings recorded. The enabled collection options are unknown.")
    : el("div", { class: "cor-tscroll flat" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Setting", "State", "Effect on This Report"].map((h) => el("th", {}, h)))), el("tbody", {}, s.map((x) => el("tr", {}, [el("td", {}, x.Name), el("td", {}, el("span", { class: `state-pill ${x.State === "On" ? "on" : x.State === "On (inert)" ? "inert" : ""}` }, x.State)), el("td", { class: "c-2" }, x.Note)])))]));
  return card("Scan Settings", [el("details", { class: "int-more" }, [el("summary", {}, "Each option is listed with its state, including Off. Read the full note."), para("Each collection option is listed with the state it was in, including Off. This table is not the full command line: the known-bad hashset sidecar (which reads and hashes matched file bodies) and search-index export with its key source are not recorded here. See the Scan Activity Log and the run's command line for those. An option that was Off was not attempted, so a missing result for it is not a negative finding. On (inert) means the option was requested but had no effect on this host or in this mode, for the reason in its row. Licence file paths and index passphrases are not listed.")]), el("div", { style: "margin-top:var(--s3)" }, body)]);
}

function footprintLog(entries, total, os) {
  if (!entries.length) return card("Scan Activity Log", el("p", { class: "t-subhead" }, "No side effects recorded."));
  const summary = el("p", { class: "t-subhead c-3", "aria-live": "polite", style: "margin:var(--s2) 0" }), tbody = el("tbody");
  // Apple support-volume filler lines fold into one row whose cell lists every line verbatim
  const grouped = (g) => {
    const first = g.group[0], list = el("div", { class: "fp-grp", hidden: "" }, g.group.map((e) => el("div", {}, [el("span", { class: "mono num" }, fmtDateTimeUtc(e.TimestampUtc)), ` ${moduleLabel(e.ModuleId)}: ${scrubModuleIds(e.Detail)}`])));
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "mono num", style: "white-space:nowrap" }, fmtDateTimeUtc(first.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(first.Kind)])), el("td", { style: "word-break:break-word" }, [...new Set(g.group.map((e) => moduleLabel(e.ModuleId)))].join(", ")), el("td", {}, [el("div", {}, `${g.mounts.length} Apple system volumes (no user data): ${g.group.length} log lines grouped. Select to list each one.`), list])]);
    const toggle = () => { list.hidden = !list.hidden; tr.setAttribute("aria-expanded", String(!list.hidden)); };
    tr.addEventListener("click", () => { if (!window.getSelection().toString()) toggle(); }); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") toggle(); });
    tr._s = g.group.map((e) => [fmtDateTimeUtc(e.TimestampUtc), kindName(e.Kind), e.ModuleId, moduleLabel(e.ModuleId), e.Detail].join(" ")).join(" ").toLowerCase() + " apple system volumes";
    return tr;
  };
  const rows = foldFootprint(entries, os).map((x) => x.group ? grouped(x) : x.entry).map((e) => {
    if (e instanceof Node) return e;
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "mono num", style: "white-space:nowrap" }, fmtDateTimeUtc(e.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(e.Kind)])), el("td", { style: "word-break:break-word" }, moduleLabel(e.ModuleId)), el("td", { class: "fp-d" }, [el("span", { class: "fp-sum" }, scrubModuleIds(fpSummary(e))), el("span", { class: "fp-full" }, scrubModuleIds(e.Detail))])]); // the summary shows on screen; the full text stays in the DOM and prints
    let det = null;
    const toggle = () => { if (window.getSelection().toString()) return; if (det) { det.remove(); det = null; tr.setAttribute("aria-expanded", "false"); return; } det = el("tr", { class: "fp-detail" }, el("td", { colspan: 4 }, el("dl", { class: "dl", style: "grid-template-columns:140px 1fr" }, [["Timestamp (UTC)", fmtDateTimeUtc(e.TimestampUtc)], ["Kind", kindName(e.Kind)], ["Module", moduleLabel(e.ModuleId)], ["Full Entry", e.Detail]].flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? "—")])))); tr.after(det); tr.setAttribute("aria-expanded", "true"); };
    tr.addEventListener("click", toggle); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") toggle(); });
    tr._s = [fmtDateTimeUtc(e.TimestampUtc), kindName(e.Kind), e.ModuleId, moduleLabel(e.ModuleId), e.Detail].join(" ").toLowerCase();
    return tr;
  });
  const apply = (q) => {
    const hits = q ? rows.filter((r) => r._s.includes(q)) : rows;
    clear(tbody); tbody.append(...hits); // every entry is in the DOM, so print carries the whole log
    summary.textContent = `Showing ${fmt(hits.length)} of ${fmt(rows.length)} rows${q ? " (filtered)" : ""}${total > entries.length ? `. footprint.json holds all ${fmt(total)} entries` : ""}.`;
  };
  const search = el("input", { type: "search", class: "ev-input", style: "height:34px;font-size:var(--fs-subhead);max-width:380px", placeholder: "Search Scan Activity Log", "aria-label": "Search Scan Activity Log", onInput: (e) => { apply(e.target.value.trim().toLowerCase()); } });
  const out = card("Scan Activity Log", [el("p", { class: "int-note" }, "Side effects the scan caused on the host, in the order they occurred. Select a row to read the full entry."), el("div", { class: "no-print", style: "margin-top:var(--s3)" }, search), summary,
    el("div", { class: "cor-tscroll fp-scroll", style: "max-height:560px" }, el("table", { class: "cor-tbl", style: "table-layout:fixed" }, [el("colgroup", {}, [el("col", { style: "width:190px" }), el("col", { style: "width:170px" }), el("col", { style: "width:220px" }), el("col")]), el("thead", {}, el("tr", {}, ["Timestamp (UTC)", "Kind", "Module", "Detail"].map((h) => el("th", {}, h)))), tbody]))]);
  apply("");
  return out;
}

export function mount(host, app) {
  const meta = app.meta ?? {}, entries = app.footprint ?? [], total = Number.isFinite(meta.FootprintEntryTotalCount) && meta.FootprintEntryTotalCount > entries.length ? meta.FootprintEntryTotalCount : entries.length;
  const mods = Array.isArray(meta.ModulesRunCollectors) ? meta.ModulesRunCollectors : Array.isArray(meta.ModulesRun) ? meta.ModulesRun : []; // the licensed collectors that ran, not the regrouped phone report groups
  clear(host);
  const elev = entries.filter((e) => e.Kind === "Elevation");
  const tl = footprintCard(app);
  const countPhrase = total > entries.length ? `${fmt(total)} entries recorded, ${fmt(entries.length)} listed here. Where one entry repeats more than 50 times, its first and last occurrence are listed with one count-only line for the rest. footprint.json holds all ${fmt(total)}` : `${fmt(entries.length)} ${entries.length === 1 ? "entry" : "entries"} recorded`;
  const kinds = countFootprintByKind(entries);
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Scan Integrity"), el("p", {}, "Scan metadata, output file hashes, module results and the Scan Activity Log.")])]),
    el("div", { class: "stack gap5" }, [
      metadata(meta, mods), modulesCard(mods, app), settingsCard(meta), hashes(meta),
      card("Integrity Statement", para("This report was generated from a read-only scan with an in-memory working store. Data collection did not modify, create or delete any file, registry key or timestamp on the target system. Side effects of running the scan (child processes, elevation, network access) are listed in the Scan Activity Log.")),
      card("Elevation Notes", elev.length === 0 ? el("p", { class: "t-subhead" }, "No elevated privilege used.") : [para(`Elevated privilege applied to ${fmt(elev.length)} recorded ${elev.length === 1 ? "event" : "events"}, in scan order:`), el("ul", { style: "margin:var(--s3) 0 0;padding:0;list-style:none" }, elev.map((e) => el("li", { class: "t-subhead c-2", style: "padding:6px 0;border-top:1px solid var(--hairline)" }, [el("span", { class: "mono c-3", style: "margin-right:8px" }, fmtDateTimeUtc(e.TimestampUtc)), e.Detail])))]),
      card("Scan Activity by Kind", el("div", { class: "int-grid" }, [el("div", {}, kinds.map(([k, n]) => kv(kindName(k), fmt(n)))), el("div", {}, [kv("Entries in This Report", fmt(entries.length)), kv("Entries Recorded", fmt(total))])])),
      tl,
      card("Side Effects of the Scan", para(`ForenSight does not write to, modify or delete anything on the target system, and does not change the access, modify or change timestamps of anything it reads. Running the scan can still leave operating-system traces outside its control, for example a Windows Prefetch entry or USBSTOR record from the media the scan ran from, or a helper process's own PID lifespan. Each one is logged below (${countPhrase}) with a timestamp, the responsible module and a plain-language explanation.`)),
      footprintLog(entries, total, meta.HostOs),
    ]));
  return { unmount() { tip.hide(); } };
}
