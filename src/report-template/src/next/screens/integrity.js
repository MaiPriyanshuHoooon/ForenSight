// Scan Integrity: the evidentiary page. Metadata, hashes, modules run, settings and the Scan Activity Log with its full count.
import { el, clear, S, ico, seg, vizCard, svgZoom, tipShow, tipHide, fmt } from "./evkit.js";
import { fmtDateTimeUtc, fmtDuration, fmtInstantZone, displayZoneName, hasDisplayZone, isUtcDisplayZone } from "../../modules/dom.js";
import { foldFootprint } from "../../modules/mac-volumes.js";
import { countFootprintByKind, footprintElapsedMinutes, modulesRan } from "../../modules/data.js";
import { moduleState, reasonText } from "../shell/names.js";

const KIND_LABEL = { CliChild: "Child Process", Elevation: "Elevation Used", TargetMount: "Target Mount", Network: "Network Access", Other: "Other Side Effect" };
const kindName = (k) => (Object.hasOwn(KIND_LABEL, k) ? KIND_LABEL[k] : k);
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
    el("div", { class: "int-grid" }, [el("div", {}, [kv("facts.json SHA-256", meta.FactsFileSha256), kv("Artefacts in facts.json", meta.FactsFileFactCount == null ? null : fmt(meta.FactsFileFactCount))]), el("div", {}, [kv("Case Database", meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} (${fmt(Number(meta.CaseDatabaseBytes ?? 0))} bytes)` : "None"), kv("Hash Manifest", manifest ?? "None")])]),
    para(meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} is a SQLite copy of the artefacts in facts.json, saved in this report folder only. The scan's working store was held in memory and discarded.` : "No case database recorded. facts.json is the complete record."),
    manifest ? para(`${manifest} lists the SHA-256 of every other file in this report folder. It is written after this report, so this report cannot confirm it exists. A file that could not be hashed is listed as "UNREADABLE" with the reason. To verify the folder, run this from inside it:`) : para("No hash manifest recorded."),
    manifest ? el("p", { class: "mono t-subhead", style: "margin:8px 0" }, `shasum -a 256 -c ${manifest}`) : null,
    manifest ? para(`Linux: sha256sum -c ${manifest}. Windows PowerShell: compare Get-FileHash -Algorithm SHA256 <file> with the line for that file.`) : null,
  ]);
}

function modulesCard(mods, app) {
  const state = (m) => [moduleState(m), m.NotRun || m.IncompleteReason ? "inert" : "on"];
  const detail = (m) => (m.NotRun ? (m.IncompleteReason ? reasonText(m) : "Not applicable on this host or not licensed.") : m.IncompleteReason ? reasonText(m) : m.IsAnalyzer ? "Analyser" : "");
  const hasDetail = mods.some((m) => detail(m)); // an all-empty Reason column is dropped
  const rows = mods.map((m) => { const [t, c] = state(m); return el("tr", {}, [el("td", {}, [el("div", {}, m.DisplayName ?? m.Id), el("code", { class: "mono t-footnote c-3" }, m.Id)]), el("td", {}, el("span", { class: `state-pill ${c}` }, t)), hasDetail ? el("td", { class: "c-2", style: "word-break:break-word" }, detail(m)) : null]); });
  return card("Modules", [para("Modules selected for this scan, with end state and reason. Results from a module that did not complete are partial."), el("div", { class: "cor-tscroll flat", style: "margin-top:var(--s3)" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Module", "State", ...(hasDetail ? ["Reason"] : [])].map((h) => el("th", {}, h)))), el("tbody", {}, rows)]))]);
}

function settingsCard(meta) {
  const s = Array.isArray(meta.Settings) ? meta.Settings : [];
  const body = s.length === 0 ? el("p", { class: "tone-warn t-subhead" }, "No scan settings recorded. The enabled collection options are unknown.")
    : el("div", { class: "cor-tscroll flat" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Setting", "State", "Effect on This Report"].map((h) => el("th", {}, h)))), el("tbody", {}, s.map((x) => el("tr", {}, [el("td", {}, x.Name), el("td", {}, el("span", { class: `state-pill ${x.State === "On" ? "on" : x.State === "On (inert)" ? "inert" : ""}` }, x.State)), el("td", { class: "c-2" }, x.Note)])))]));
  return card("Scan Settings", [el("details", { class: "int-more" }, [el("summary", {}, "Each option is listed with its state, including Off. Read the full note."), para("Each collection option is listed with the state it was in, including Off. This table is not the full command line: the known-bad hashset sidecar (which reads and hashes matched file bodies) and search-index export with its key source are not recorded here. See the Scan Activity Log and the run's command line for those. An option that was Off was not attempted, so a missing result for it is not a negative finding. On (inert) means the option was requested but had no effect on this host or in this mode, for the reason in its row. Licence file paths and index passphrases are not listed.")]), el("div", { style: "margin-top:var(--s3)" }, body)]);
}

function charts(entries, meta) {
  const start = Date.parse(meta.ScanStartUtc ?? entries[0]?.TimestampUtc), end = Date.parse(meta.ScanEndUtc ?? entries.at(-1)?.TimestampUtc ?? "") || start;
  const mins = Math.max((end - start) / 60000, 0.5), el_ = footprintElapsedMinutes(entries, meta.ScanStartUtc ?? entries[0]?.TimestampUtc), counts = countFootprintByKind(entries).filter(([, n]) => n > 0);
  let mode = "kind", z = null;
  const sg = seg([{ key: "kind", label: "By Kind" }, { key: "cum", label: "Cumulative" }], "kind", (k) => { mode = k; draw(); }, "Scan activity view");
  const c = vizCard({ title: "Scan Activity Timeline", sub: "Side effects recorded during the scan, by time and kind. Hover a mark for its entry.", bodyCls: "panable", ctrl: [sg.node], onZoom: (f) => z?.zoom(f), onReset: () => z?.reset(), onExpand: () => draw() });
  function draw() {
    clear(c.body);
    if (!entries.length) { c.body.appendChild(el("p", { class: "tone-good t-subhead", style: "padding:var(--s4)" }, "No side effects recorded.")); return; }
    const W = Math.max(560, (c.body.clientWidth || 900) - 8), L = 150, R = W - 20, kinds = counts.map(([k]) => k), rowH = 34, H = 40 + kinds.length * rowH + 30;
    const x = (m) => L + (m / mins) * (R - L), svg = S("svg", { width: W, height: H, class: "ev-chart", role: "img", "aria-label": "Scan activity timeline" });
    for (let i = 0; i <= 5; i++) { const m = (mins * i) / 5; svg.append(S("line", { class: "grd", x1: x(m), x2: x(m), y1: 12, y2: H - 28, stroke: "var(--hairline)" }), S("text", { x: x(m), y: H - 10, "text-anchor": "middle", fill: "var(--label-3)" }, `${m.toFixed(m < 10 ? 1 : 0)} min`)); }
    if (mode === "kind") {
      kinds.forEach((k, i) => {
        const y = 30 + i * rowH, n = counts[i][1];
        svg.append(S("text", { x: 0, y: y + 4, class: "lab", fill: "var(--label-2)" }, `${kindName(k)}`), S("text", { x: L - 10, y: y + 4, "text-anchor": "end", fill: "var(--label-3)" }, fmt(n)), S("line", { x1: L, x2: R, y1: y, y2: y, stroke: "var(--hairline)" }));
        // ponytail: one mark per entry, capped at 600 per lane so a 12k-entry scan stays drawable; the log below lists every entry
        el_.filter((e) => e.Kind === k).slice(0, 600).forEach((e) => { const d = S("circle", { cx: x(e.elapsedMinutes), cy: y, r: 3.6, fill: "var(--tint)", "fill-opacity": 0.55, "data-hit": "" }); d.addEventListener("pointermove", (ev) => tipShow(ev, kindName(e.Kind), [["When", fmtDateTimeUtc(e.TimestampUtc)], ["Module", e.ModuleId], ["Entry", String(e.Detail).slice(0, 160)]])); d.addEventListener("pointerleave", tipHide); svg.appendChild(d); });
      });
    } else {
      const total = entries.length, y = (n) => H - 28 - (n / total) * (H - 56);
      let d = `M${x(0)} ${y(0)}`; el_.forEach((e, i) => { d += `H${x(e.elapsedMinutes)}V${y(i + 1)}`; }); d += `H${R}`;
      svg.append(S("path", { d, fill: "none", stroke: "var(--tint)", "stroke-width": 2 }), S("text", { x: 0, y: 20, class: "lab", fill: "var(--label-2)" }, `${fmt(total)} entries`));
      const hit = S("rect", { x: L, y: 12, width: R - L, height: H - 40, fill: "transparent", "data-hit": "" });
      hit.addEventListener("pointermove", (ev) => { const r = svg.getBoundingClientRect(), m = ((ev.clientX - r.left) * (W / r.width) - L) / (R - L) * mins; const n = el_.filter((e) => e.elapsedMinutes <= m).length; tipShow(ev, `${Math.max(0, m).toFixed(1)} min into the scan`, [["Entries so far", fmt(n)]]); });
      hit.addEventListener("pointerleave", tipHide); svg.appendChild(hit);
    }
    svg.dataset.w = W; svg.dataset.h = H; svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    c.body.appendChild(svg); z = svgZoom(c.body, svg);
  }
  c.draw = draw;
  return c;
}

function footprintLog(entries, total, os) {
  if (!entries.length) return card("Scan Activity Log", el("p", { class: "t-subhead" }, "No side effects recorded."));
  const summary = el("p", { class: "t-subhead c-3", "aria-live": "polite", style: "margin:var(--s2) 0" }), tbody = el("tbody");
  // Apple support-volume filler lines fold into one row whose cell lists every line verbatim
  const grouped = (g) => {
    const first = g.group[0], list = el("div", { class: "fp-grp", hidden: "" }, g.group.map((e) => el("div", {}, [el("span", { class: "mono num" }, fmtDateTimeUtc(e.TimestampUtc)), ` ${e.ModuleId}: ${e.Detail}`])));
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "mono num", style: "white-space:nowrap" }, fmtDateTimeUtc(first.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(first.Kind)])), el("td", { class: "mono", style: "word-break:break-all" }, [...new Set(g.group.map((e) => e.ModuleId))].join(", ")), el("td", {}, [el("div", {}, `${g.mounts.length} Apple system volumes (no user data): ${g.group.length} log lines grouped. Select to list each one.`), list])]);
    const toggle = () => { list.hidden = !list.hidden; tr.setAttribute("aria-expanded", String(!list.hidden)); };
    tr.addEventListener("click", () => { if (!window.getSelection().toString()) toggle(); }); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") toggle(); });
    tr._s = g.group.map((e) => [fmtDateTimeUtc(e.TimestampUtc), kindName(e.Kind), e.ModuleId, e.Detail].join(" ")).join(" ").toLowerCase() + " apple system volumes";
    return tr;
  };
  const rows = foldFootprint(entries, os).map((x) => x.group ? grouped(x) : x.entry).map((e) => {
    if (e instanceof Node) return e;
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "mono num", style: "white-space:nowrap" }, fmtDateTimeUtc(e.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(e.Kind)])), el("td", { class: "mono", style: "word-break:break-all" }, e.ModuleId), el("td", { class: "fp-d", title: String(e.Detail).length > 120 ? String(e.Detail).slice(0, 600) : null }, e.Detail)]); // full text in the DOM; CSS ellipsis on screen, wrapped in print
    let det = null;
    const toggle = () => { if (window.getSelection().toString()) return; if (det) { det.remove(); det = null; tr.setAttribute("aria-expanded", "false"); return; } det = el("tr", { class: "fp-detail" }, el("td", { colspan: 4 }, el("dl", { class: "dl", style: "grid-template-columns:140px 1fr" }, [["Timestamp (UTC)", fmtDateTimeUtc(e.TimestampUtc)], ["Kind", kindName(e.Kind)], ["Module", e.ModuleId], ["Detail", e.Detail]].flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v ?? "—")])))); tr.after(det); tr.setAttribute("aria-expanded", "true"); };
    tr.addEventListener("click", toggle); tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") toggle(); });
    tr._s = [fmtDateTimeUtc(e.TimestampUtc), kindName(e.Kind), e.ModuleId, e.Detail].join(" ").toLowerCase();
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
  const tl = charts(entries, meta);
  const countPhrase = total > entries.length ? `${fmt(total)} entries recorded, ${fmt(entries.length)} listed here. Where one entry repeats more than 50 times, its first and last occurrence are listed with one count-only line for the rest. footprint.json holds all ${fmt(total)}` : `${fmt(entries.length)} ${entries.length === 1 ? "entry" : "entries"} recorded`;
  const kinds = countFootprintByKind(entries);
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Scan Integrity"), el("p", {}, "Scan metadata, output file hashes, module results and the Scan Activity Log.")])]),
    el("div", { class: "stack gap5" }, [
      metadata(meta, mods), modulesCard(mods, app), settingsCard(meta), hashes(meta),
      card("Integrity Statement", para("This report was generated from a read-only scan with an in-memory working store. Data collection did not modify, create or delete any file, registry key or timestamp on the target system. Side effects of running the scan (child processes, elevation, network access) are listed in the Scan Activity Log.")),
      card("Elevation Notes", elev.length === 0 ? el("p", { class: "t-subhead" }, "No elevated privilege used.") : [para(`Elevated privilege applied to ${fmt(elev.length)} recorded ${elev.length === 1 ? "event" : "events"}, in scan order:`), el("ul", { style: "margin:var(--s3) 0 0;padding:0;list-style:none" }, elev.map((e) => el("li", { class: "t-subhead c-2", style: "padding:6px 0;border-top:1px solid var(--hairline)" }, [el("span", { class: "mono c-3", style: "margin-right:8px" }, fmtDateTimeUtc(e.TimestampUtc)), e.Detail])))]),
      card("Scan Activity by Kind", el("div", { class: "int-grid" }, [el("div", {}, kinds.map(([k, n]) => kv(kindName(k), fmt(n)))), el("div", {}, [kv("Entries in This Report", fmt(entries.length)), kv("Entries Recorded", fmt(total))])])),
      tl.node,
      card("Side Effects of the Scan", para(`ForenSight does not write to, modify or delete anything on the target system, and does not change the access, modify or change timestamps of anything it reads. Running the scan can still leave operating-system traces outside its control, for example a Windows Prefetch entry or USBSTOR record from the media the scan ran from, or a helper process's own PID lifespan. Each one is logged below (${countPhrase}) with a timestamp, the responsible module and a plain-language explanation.`)),
      footprintLog(entries, total, meta.HostOs),
    ]));
  requestAnimationFrame(() => tl.draw());
  let t; const onr = () => { clearTimeout(t); t = setTimeout(() => tl.draw(), 120); }; window.addEventListener("resize", onr);
  return { unmount() { window.removeEventListener("resize", onr); tipHide(); } };
}
