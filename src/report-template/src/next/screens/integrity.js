// Scan Integrity: the evidentiary page. Metadata, hashes, modules run, settings and the Scan Activity Log with its full count.
import { el, clear, fmt } from "./evkit.js";
import { tip, landOn } from "../shell/kit.js";
import "./integrity.css";
import { footprintCard } from "../dash/charts.js";
import { fmtDateTimeUtc, fmtDuration, fmtInstantZone, displayZoneName, hasDisplayZone, isUtcDisplayZone } from "../../modules/dom.js";
import { foldFootprint } from "../../modules/mac-volumes.js";
import { fpKindName, fpSummary } from "../../modules/data.js";
import { moduleState, reasonText, moduleLabel, scrubModuleIds } from "../shell/names.js";

const kindName = fpKindName;
const kv = (k, v) => (v == null || v === "" ? null : el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v", style: "word-break:break-word;min-width:0" }, v)]));
const card = (title, kids, id) => el("section", { class: "card", id }, [el("div", { class: "card-head" }, el("h3", {}, title)), ...[].concat(kids)]);
const para = (t) => el("p", { class: "int-note" }, t);
// scanner text is written in neutral case; emphasis capitals from older scans are lowered here
const calm = (t) => String(t ?? "").replace(/\b(NOT|NARROW|ABSENCE|ONLY|ONE|ON|IS|AND)\b/g, (w) => w.toLowerCase()).replace(/^./, (c) => c.toUpperCase());
const firstSentence = (t) => {
  const m = /^(.+?[.!?])\s+(\S[\s\S]*)$/.exec(t); if (!m) return [t, ""];
  const n = m[1].length < 28 ? /^(.+?[.!?])(?:\s+(\S[\s\S]*))?$/.exec(m[2]) : null; // a short opener ("Not looked for.") takes the next sentence with it
  return n ? [`${m[1]} ${n[1]}`, n[2] ?? ""] : [m[1], m[2]];
};

function metadata(meta) {
  const zone = meta.DisplayTimeZone && !hasDisplayZone() ? `${meta.DisplayTimeZone} is not available in this browser. Times are shown in UTC.` : null;
  return card("Scan Details", el("div", { class: "int-grid" }, [
    el("div", {}, [kv("Case Number", meta.CaseNumber), kv("Operating System", meta.HostOs), kv("Privilege Level", meta.PrivilegeLevel), kv("Target Scanned", meta.TargetPath), kv("Scan Template", meta.ScanTemplateId ?? "Modules selected individually"), kv("Software Version", meta.ToolVersion), kv("Installed Version", meta.InstalledVersion), kv("Update Status", meta.VersionPointerState), kv("Report Time Zone", zone)]),
    el("div", {}, [kv("Scan Start (UTC)", fmtDateTimeUtc(meta.ScanStartUtc)), hasDisplayZone() && !isUtcDisplayZone() ? kv(`Scan Start (${meta.DisplayTimeZone})`, fmtInstantZone(meta.ScanStartUtc)) : null,
      kv("Scan End (UTC)", fmtDateTimeUtc(meta.ScanEndUtc)), hasDisplayZone() && !isUtcDisplayZone() ? kv(`Scan End (${meta.DisplayTimeZone})`, fmtInstantZone(meta.ScanEndUtc)) : null, kv("Duration", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)), kv("Items Processed", meta.ItemsProcessed == null ? null : fmt(meta.ItemsProcessed))]),
  ]));
}

function hashes(meta) {
  const manifest = meta.HashManifestFile;
  return card("Hashes and Output Files", [
    el("div", { class: "int-grid" }, [el("div", {}, [kv("facts.json SHA-256", meta.FactsFileSha256), kv("Artifacts in facts.json", meta.FactsFileFactCount == null ? null : fmt(meta.FactsFileFactCount))]), el("div", {}, [kv("Case Database", meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} (${fmt(Number(meta.CaseDatabaseBytes ?? 0))} bytes)` : "None"), kv("Hash Manifest", manifest ?? "None")])]),
    manifest ? el("div", { class: "int-verify" }, [el("p", { class: "int-note" }, `${manifest} lists the SHA-256 of every other file in this folder and is written after this report. To verify, run inside the report folder:`),
      el("p", { class: "num t-subhead", style: "margin:var(--s2) 0 0" }, `macOS: shasum -a 256 -c ${manifest}   ·   Linux: sha256sum -c ${manifest}   ·   Windows: Get-FileHash -Algorithm SHA256 <file>`)]) : null,
  ]);
}

function modulesCard(mods) {
  const state = (m) => [moduleState(m), m.NotRun || m.IncompleteReason ? "inert" : "on"];
  const detail = (m) => (m.NotRun ? (m.IncompleteReason ? reasonText(m) : "Not applicable on this host or not licensed.") : m.IncompleteReason ? reasonText(m) : "");
  const hasDetail = mods.some((m) => detail(m)); // an all-empty Reason column is dropped
  const sorted = [...mods].sort((a, b) => Number(!!b.NotRun || !!b.IncompleteReason) - Number(!!a.NotRun || !!a.IncompleteReason) || Number(!!a.IsAnalyzer) - Number(!!b.IsAnalyzer)); // problems first, then modules, then analysers
  const rows = sorted.map((m) => { const [t, c] = state(m); return el("tr", {}, [el("td", {}, moduleLabel(m.Id)), el("td", {}, el("span", { class: `state-pill ${c}` }, t)), hasDetail ? el("td", { class: "c-2", style: "word-break:break-word" }, detail(m)) : null]); });
  return card("Modules and Analysers", el("div", { class: "cor-tscroll flat" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Name", "State", ...(hasDetail ? ["Reason"] : [])].map((h) => el("th", {}, h)))), el("tbody", {}, rows)])), "int-modules");
}

function settingsCard(meta) {
  const s = (Array.isArray(meta.Settings) ? meta.Settings : []).slice().sort((a, b) => Number(b.State === "Off" ? 0 : 1) - Number(a.State === "Off" ? 0 : 1)); // enabled options first
  const note = (t) => {
    const [a, b] = firstSentence(calm(t));
    if (!b) return a;
    const rest = el("span", { class: "int-rest", hidden: "" }, ` ${b}`), more = el("button", { type: "button", class: "dz-link int-morebtn no-print", onClick: () => { rest.hidden = !rest.hidden; more.textContent = rest.hidden ? "More" : "Less"; } }, "More");
    return el("span", {}, [a, rest, " ", more]);
  };
  const body = s.length === 0 ? el("p", { class: "t-subhead" }, "No scan settings recorded.")
    : el("div", { class: "cor-tscroll flat" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Setting", "State", "Effect"].map((h) => el("th", {}, h)))), el("tbody", {}, s.map((x) => el("tr", {}, [el("td", {}, x.Name), el("td", {}, el("span", { class: `state-pill ${x.State === "On" ? "on" : x.State === "On (inert)" ? "inert" : ""}` }, x.State)), el("td", { class: "c-2" }, note(x.Note))])))]));
  return card("Scan Settings", body);
}

function footprintLog(entries, total, os) {
  if (!entries.length) return card("Scan Activity Log", el("p", { class: "t-subhead" }, "No scan activity recorded."), "int-log");
  const summary = el("p", { class: "t-subhead c-3", "aria-live": "polite", style: "margin:var(--s2) 0" }), tbody = el("tbody");
  // Apple support-volume filler lines fold into one row whose cell lists every line verbatim
  const grouped = (g) => {
    const first = g.group[0], list = el("div", { class: "fp-grp", hidden: "" }, g.group.map((e) => el("div", {}, [el("span", { class: "num" }, fmtDateTimeUtc(e.TimestampUtc)), ` ${moduleLabel(e.ModuleId)}: ${scrubModuleIds(e.Detail)}`])));
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "num", style: "white-space:nowrap" }, fmtDateTimeUtc(first.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(first.Kind)])), el("td", { style: "word-break:break-word" }, [...new Set(g.group.map((e) => moduleLabel(e.ModuleId)))].join(", ")), el("td", {}, [el("div", {}, `${g.mounts.length} Apple system volumes: ${g.group.length} log lines grouped`), list])]);
    const toggle = () => { list.hidden = !list.hidden; tr.setAttribute("aria-expanded", String(!list.hidden)); };
    tr.addEventListener("click", () => { if (!window.getSelection().toString()) toggle(); }); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") toggle(); });
    tr._s = g.group.map((e) => [fmtDateTimeUtc(e.TimestampUtc), kindName(e.Kind), e.ModuleId, moduleLabel(e.ModuleId), e.Detail].join(" ")).join(" ").toLowerCase() + " apple system volumes"; tr._k = first.Kind;
    return tr;
  };
  const rows = foldFootprint(entries, os).map((x) => x.group ? grouped(x) : x.entry).map((e) => {
    if (e instanceof Node) return e;
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "num", style: "white-space:nowrap" }, fmtDateTimeUtc(e.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(e.Kind)])), el("td", { style: "word-break:break-word" }, moduleLabel(e.ModuleId)), el("td", { class: "fp-d" }, [el("span", { class: "fp-sum" }, scrubModuleIds(fpSummary(e))), el("span", { class: "fp-full" }, scrubModuleIds(e.Detail))])]); // the summary shows on screen; the full text stays in the DOM and prints
    let det = null;
    const toggle = () => { if (window.getSelection().toString()) return; if (det) { det.remove(); det = null; tr.setAttribute("aria-expanded", "false"); return; } det = el("tr", { class: "fp-detail" }, el("td", { colspan: 4 }, el("dl", { class: "dl", style: "grid-template-columns:140px 1fr" }, [["Time (UTC)", fmtDateTimeUtc(e.TimestampUtc)], ["Kind", kindName(e.Kind)], ["Module", moduleLabel(e.ModuleId)], ["Full Entry", scrubModuleIds(e.Detail)]].flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? "—")])))); tr.after(det); tr.setAttribute("aria-expanded", "true"); };
    tr.addEventListener("click", toggle); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") toggle(); });
    tr._s = [fmtDateTimeUtc(e.TimestampUtc), kindName(e.Kind), e.ModuleId, moduleLabel(e.ModuleId), e.Detail].join(" ").toLowerCase(); tr._k = e.Kind;
    return tr;
  });
  let q = "";
  const apply = () => {
    const hits = q ? rows.filter((r) => r._s.includes(q)) : rows;
    clear(tbody); tbody.append(...hits); // every entry is in the DOM, so print carries the whole log
    summary.textContent = hits.length === rows.length ? `${fmt(rows.length)} rows${total > entries.length ? `. footprint.json holds all ${fmt(total)} entries` : ""}.` : `${fmt(hits.length)} of ${fmt(rows.length)} rows.`;
  };
  const search = el("input", { type: "search", class: "ev-input", style: "height:34px;font-size:var(--fs-subhead);max-width:380px", placeholder: "Search Scan Activity Log", "aria-label": "Search Scan Activity Log", onInput: (e) => { q = e.target.value.trim().toLowerCase(); apply(); } });
  const out = card("Scan Activity Log", [el("div", { class: "no-print" }, search), summary,
    el("div", { class: "cor-tscroll fp-scroll", style: "max-height:560px" }, el("table", { class: "cor-tbl", style: "table-layout:fixed" }, [el("colgroup", {}, [el("col", { style: "width:190px" }), el("col", { style: "width:170px" }), el("col", { style: "width:220px" }), el("col")]), el("thead", {}, el("tr", {}, ["Time (UTC)", "Kind", "Module", "Detail"].map((h) => el("th", {}, h)))), tbody]))], "int-log");
  out.setKind = (k) => { search.value = k ? kindName(k) : ""; q = search.value.toLowerCase(); apply(); };
  apply();
  return out;
}

const tile = (v, k, onClick) => el(onClick ? "button" : "div", { class: "card int-tile", type: onClick ? "button" : null, onClick }, [el("span", { class: "v num" }, v), el("span", { class: "k" }, k)]);

export function mount(host, app) {
  const meta = app.meta ?? {}, entries = app.footprint ?? [], total = Number.isFinite(meta.FootprintEntryTotalCount) && meta.FootprintEntryTotalCount > entries.length ? meta.FootprintEntryTotalCount : entries.length;
  const mods = Array.isArray(meta.ModulesRunCollectors) ? meta.ModulesRunCollectors : Array.isArray(meta.ModulesRun) ? meta.ModulesRun : []; // the licensed collectors that ran, not the regrouped phone report groups
  clear(host);
  const tl = footprintCard(app), log = footprintLog(entries, total, meta.HostOs), modsCard = modulesCard(mods);
  const bad = mods.filter((m) => m.NotRun || m.IncompleteReason).length, elev = entries.filter((e) => e.Kind === "Elevation").length;
  const sub = [meta.HostOs ? `${meta.HostOs} scan` : "Scan", meta.TargetPath ? `of ${meta.TargetPath}` : null, meta.PrivilegeLevel ? `· ${meta.PrivilegeLevel}` : null].filter(Boolean).join(" ");
  const jump = (node, k) => () => { if (k !== undefined) node.setKind?.(k); landOn(node); };
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Scan Integrity"), el("p", {}, sub)])]),
    el("div", { class: "stack gap5" }, [
      el("div", { class: "int-tiles" }, [tile(fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc), "Scan Time"), mods.length ? tile(`${fmt(mods.length - bad)} of ${fmt(mods.length)}`, "Modules Completed", jump(modsCard)) : null,
        meta.FactsFileFactCount != null ? tile(fmt(meta.FactsFileFactCount), "Artifacts in facts.json") : null, tile(fmt(total), "Scan Activity Entries", jump(log, null)), elev ? tile(fmt(elev), "Administrator Access Entries", jump(log, "Elevation")) : null]),
      metadata(meta), modsCard, settingsCard(meta), hashes(meta),
      card("Integrity Statement", para("This report was generated from a read-only scan with an in-memory working store. No file, registry key or timestamp on the target system was modified, created or deleted. Running the scan can still leave operating-system traces outside its control, such as a Prefetch entry or USB record from the media it ran from. Each is listed in the Scan Activity Log.")),
      tl, log,
    ]));
  return { unmount() { tip.hide(); } };
}
