// Scan integrity: the evidentiary page. Metadata, hashes, modules run, settings, the honest footprint log with its full count. Wording stays exhaustive.
import { el, clear, S, ico, seg, vizCard, svgZoom, tipShow, tipHide, fmt } from "./evkit.js";
import { fmtDateTimeUtc, fmtDuration, fmtInstantZone, displayZoneName, hasDisplayZone, isUtcDisplayZone } from "../../modules/dom.js";
import { foldFootprint } from "../../modules/mac-volumes.js";
import { countFootprintByKind, footprintElapsedMinutes } from "../../modules/data.js";

const KIND_LABEL = { CliChild: "CLI child process", Elevation: "Elevation used", TargetMount: "Target mount", Network: "Network egress", Other: "Other side effect" };
const kindName = (k) => (Object.hasOwn(KIND_LABEL, k) ? KIND_LABEL[k] : k);
const kv = (k, v) => el("div", { class: "kv" }, [el("span", { class: "k" }, k), el("span", { class: "v mono", style: "word-break:break-word;min-width:0" }, v ?? "—")]);
const card = (title, kids, sub) => el("section", { class: "card" }, [el("div", { class: "card-head" }, [el("div", {}, [el("h3", {}, title), sub ? el("p", { class: "sub" }, sub) : null])]), ...[].concat(kids)]);
const para = (t) => el("p", { class: "int-note" }, t);

function metadata(meta, mods) {
  const ran = mods.filter((m) => !m.NotRun), notRun = mods.length - ran.length, partial = ran.filter((m) => m.IncompleteReason).length;
  return card("Scan metadata", el("div", { class: "int-grid" }, [
    el("div", {}, [kv("Tool version", meta.ToolVersion), kv("Installed version", meta.InstalledVersion), kv("Version pointer", meta.VersionPointerState), kv("Case number", meta.CaseNumber),
      meta.DisplayTimeZone ? kv("Report time zone", hasDisplayZone() ? displayZoneName() : `${meta.DisplayTimeZone} was chosen, but this browser does not know it; times are shown in UTC`) : null,
      kv("Host OS", meta.HostOs), kv("Privilege level", meta.PrivilegeLevel)]),
    el("div", {}, [kv("Scan start (UTC)", fmtDateTimeUtc(meta.ScanStartUtc)), hasDisplayZone() && !isUtcDisplayZone() ? kv(`Scan start (${meta.DisplayTimeZone})`, fmtInstantZone(meta.ScanStartUtc)) : null,
      kv("Scan end (UTC)", fmtDateTimeUtc(meta.ScanEndUtc)), kv("Duration", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)), kv("Target scanned", meta.TargetPath), kv("Scan template", meta.ScanTemplateId ?? "None; modules selected individually"),
      kv("Items processed", meta.ItemsProcessed == null ? null : fmt(meta.ItemsProcessed)), kv("Modules run", String(ran.length)), partial ? kv("Modules that ended incomplete", String(partial)) : null, notRun > 0 ? kv("Modules selected but not run", String(notRun)) : null]),
  ]));
}

function hashes(meta) {
  const manifest = meta.HashManifestFile;
  return card("Hashes and output files", [
    el("div", { class: "int-grid" }, [el("div", {}, [kv("facts.json SHA-256", meta.FactsFileSha256), kv("Facts in facts.json", meta.FactsFileFactCount == null ? null : fmt(meta.FactsFileFactCount))]), el("div", {}, [kv("Case database", meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} (${fmt(Number(meta.CaseDatabaseBytes ?? 0))} bytes)` : "none"), kv("Hash manifest", manifest ?? "none")])]),
    para(meta.CaseDatabaseFile ? `${meta.CaseDatabaseFile} (${fmt(Number(meta.CaseDatabaseBytes ?? 0))} bytes) is a SQLite copy of this run's final fact list, the same facts as facts.json, written only into this report folder. The scan's working store stayed in memory and was discarded.` : "No case database was exported for this run; facts.json is the complete record."),
    manifest ? para(`The run writes ${manifest} last, after this report: the SHA-256 of every other file in this report folder (report.html, facts.json, footprint.json${meta.CaseDatabaseFile ? `, ${meta.CaseDatabaseFile}` : ""}, and anything carved or extracted). It does not list itself, and a file it could not hash appears as an UNREADABLE line with the reason. This report cannot confirm the manifest was written; if it is absent, the run could not write it. To verify the folder has not changed, run from inside it:`) : para("No hash manifest was written for this run."),
    manifest ? el("p", { class: "mono t-subhead", style: "margin:8px 0" }, `shasum -a 256 -c ${manifest}`) : null,
    manifest ? para(`Linux: sha256sum -c ${manifest}. Windows PowerShell: compare Get-FileHash -Algorithm SHA256 <file> with the line for that file.`) : null,
  ]);
}

function modulesCard(mods, app) {
  const state = (m) => (m.NotRun ? ["Not run", "inert"] : m.IncompleteReason ? ["Incomplete", "inert"] : ["Ran to completion", "on"]);
  const detail = (m) => (m.NotRun ? (m.IncompleteReason ?? "Selected but superseded, not entitled, or not applicable on this host, so it did not run.") : m.IncompleteReason ?? (m.IsAnalyzer ? "Analyzer over the collected facts" : ""));
  const hasDetail = mods.some((m) => detail(m)); // an all-empty Detail column is dropped
  const rows = mods.map((m) => { const [t, c] = state(m); return el("tr", {}, [el("td", {}, [el("div", {}, m.DisplayName ?? m.Id), el("code", { class: "mono t-footnote c-3" }, m.Id)]), el("td", {}, el("span", { class: `state-pill ${c}` }, t)), hasDetail ? el("td", { class: "c-2", style: "word-break:break-word" }, detail(m)) : null]); });
  return card("Modules", [para("Every module the scan selected. A module that ended incomplete, or never ran, is named here with its reason: nothing in this report may be read as a finding about a module that did not run to completion."), el("div", { class: "cor-tscroll flat", style: "margin-top:var(--s3)" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Module", "State", ...(hasDetail ? ["Detail"] : [])].map((h) => el("th", {}, h)))), el("tbody", {}, rows)]))]);
}

function settingsCard(meta) {
  const s = Array.isArray(meta.Settings) ? meta.Settings : [];
  const body = s.length === 0 ? el("p", { class: "tone-warn t-subhead" }, "No scan settings were recorded for this scan; this report cannot state which collection options were enabled or disabled.")
    : el("div", { class: "cor-tscroll flat" }, el("table", { class: "cor-tbl int-tbl" }, [el("thead", {}, el("tr", {}, ["Setting", "State", "What this means for this report"].map((h) => el("th", {}, h)))), el("tbody", {}, s.map((x) => el("tr", {}, [el("td", {}, x.Name), el("td", {}, el("span", { class: `state-pill ${x.State === "On" ? "on" : x.State === "On (inert)" ? "inert" : ""}` }, x.State)), el("td", { class: "c-2" }, x.Note)])))]));
  return card("Scan settings", [el("details", { class: "int-more" }, [el("summary", {}, "The collection options below show the state each was actually in, including Off. Read the full note."), para("The collection options listed below are shown with the state they were actually in for this scan, including the ones that were OFF. This table is NOT the complete command line, and must not be read as one: two further options this build accepts are not yet recorded here: the known-bad hashset sidecar (which, when a hashset is loaded, additionally reads and hashes matched file bodies) and persistent search-index export with its key source. Consult the footprint log and the run's own command line for those. An option shown as Off was never attempted, so nothing in this report may be read as a finding about it: “nothing of that kind was found” and “the tool never looked for it” are different statements, and this table is what tells them apart. An option shown as On (inert) was requested by the operator but could do nothing on this host or in this mode, for the reason given in its own row. Secrets and credentials the operator supplied (licence file paths, index passphrases) are deliberately excluded; this table lists settings, never key material.")]), el("div", { style: "margin-top:var(--s3)" }, body)]);
}

function charts(entries, meta) {
  const start = Date.parse(meta.ScanStartUtc ?? entries[0]?.TimestampUtc), end = Date.parse(meta.ScanEndUtc ?? entries.at(-1)?.TimestampUtc ?? "") || start;
  const mins = Math.max((end - start) / 60000, 0.5), el_ = footprintElapsedMinutes(entries, meta.ScanStartUtc ?? entries[0]?.TimestampUtc), counts = countFootprintByKind(entries).filter(([, n]) => n > 0);
  let mode = "kind", z = null;
  const sg = seg([{ key: "kind", label: "By kind" }, { key: "cum", label: "Cumulative" }], "kind", (k) => { mode = k; draw(); }, "Footprint view");
  const c = vizCard({ title: "Footprint timeline", sub: "When each recorded side effect happened during the scan, and how many of each kind. Hover a mark for its entry.", bodyCls: "panable", ctrl: [sg.node], onZoom: (f) => z?.zoom(f), onReset: () => z?.reset(), onExpand: () => draw() });
  function draw() {
    clear(c.body);
    if (!entries.length) { c.body.appendChild(el("p", { class: "tone-good t-subhead", style: "padding:var(--s4)" }, "No side effects were recorded for this scan.")); return; }
    const W = Math.max(560, (c.body.clientWidth || 900) - 8), L = 150, R = W - 20, kinds = counts.map(([k]) => k), rowH = 34, H = 40 + kinds.length * rowH + 30;
    const x = (m) => L + (m / mins) * (R - L), svg = S("svg", { width: W, height: H, class: "ev-chart", role: "img", "aria-label": "Footprint timeline" });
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
      svg.append(S("path", { d, fill: "none", stroke: "var(--tint)", "stroke-width": 2 }), S("text", { x: 0, y: 20, class: "lab", fill: "var(--label-2)" }, `${fmt(total)} entries in this exhibit`));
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
  if (!entries.length) return card("Footprint log", el("p", { class: "tone-good t-subhead" }, "No side effects were recorded for this scan."));
  const summary = el("p", { class: "t-subhead c-3", "aria-live": "polite", style: "margin:var(--s2) 0" }), tbody = el("tbody");
  // Apple support-volume filler lines fold into one row whose cell lists every line verbatim
  const grouped = (g) => {
    const first = g.group[0], list = el("div", { class: "fp-grp", hidden: "" }, g.group.map((e) => el("div", {}, [el("span", { class: "mono num" }, fmtDateTimeUtc(e.TimestampUtc)), ` ${e.ModuleId}: ${e.Detail}`])));
    const tr = el("tr", { class: "click fp-row", tabindex: "0", "aria-expanded": "false" }, [el("td", { class: "mono num", style: "white-space:nowrap" }, fmtDateTimeUtc(first.TimestampUtc)), el("td", {}, el("span", { class: "kind-pill" }, [el("i"), kindName(first.Kind)])), el("td", { class: "mono", style: "word-break:break-all" }, [...new Set(g.group.map((e) => e.ModuleId))].join(", ")), el("td", {}, [el("div", {}, `${g.mounts.length} Apple system volumes (no user data): ${g.group.length} scan log lines folded here. Select to list each one.`), list])]);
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
    summary.textContent = `Showing ${fmt(hits.length)} of ${fmt(rows.length)} ${q ? "matching " : ""}rows (${fmt(entries.length)} entries) in this exhibit${total > entries.length ? `; footprint.json holds all ${fmt(total)}` : ""}.`;
  };
  const search = el("input", { type: "search", class: "ev-input", style: "height:34px;font-size:var(--fs-subhead);max-width:380px", placeholder: "Search the footprint log", "aria-label": "Search the footprint log", onInput: (e) => { apply(e.target.value.trim().toLowerCase()); } });
  const out = card("Footprint log", [el("p", { class: "int-note" }, "Every unavoidable side effect the scan process itself caused on the host, recorded in the exact order it occurred, presented verbatim, unsorted and unfiltered, for court-defensibility. Select any row to read its full entry."), el("div", { class: "no-print", style: "margin-top:var(--s3)" }, search), summary,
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
  const countPhrase = total > entries.length ? `${fmt(total)} entrie(s) this scan, of which this exhibit lists ${fmt(entries.length)}; where one disclosure repeated more than 50 times, its first and last occurrence are shown verbatim with one aggregated count-only line standing in for the rest, and footprint.json in this same folder holds all ${fmt(total)} individually` : `${fmt(entries.length)} entrie(s) this scan`;
  const kinds = countFootprintByKind(entries);
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Scan integrity"), el("p", {}, "Scan metadata, hashes, what ran and what did not, the honest footprint disclosure, and the verbatim record of every side effect this scan itself caused.")])]),
    el("div", { class: "stack gap5" }, [
      metadata(meta, mods), modulesCard(mods, app), settingsCard(meta), hashes(meta),
      card("Integrity statement", para("This report was generated from an ephemeral, in-memory, read-only forensic scan. No file, registry key, or timestamp on the target system was modified, created, or deleted by data collection. Unavoidable side effects the scan process itself caused (spawned child processes, elevation use, network egress) are enumerated verbatim below, not omitted.")),
      card("Elevation notes", elev.length === 0 ? el("p", { class: "tone-good t-subhead" }, "No elevated privilege was used at any point during this scan.") : [para(`Elevated privilege was in effect for ${fmt(elev.length)} recorded event(s) during this scan, listed verbatim in scan order:`), el("ul", { style: "margin:var(--s3) 0 0;padding:0;list-style:none" }, elev.map((e) => el("li", { class: "t-subhead c-2", style: "padding:6px 0;border-top:1px solid var(--hairline)" }, [el("span", { class: "mono c-3", style: "margin-right:8px" }, fmtDateTimeUtc(e.TimestampUtc)), e.Detail])))]),
      card("Footprint entries by kind", el("div", { class: "int-grid" }, [el("div", {}, kinds.map(([k, n]) => kv(kindName(k), fmt(n)))), el("div", {}, [kv("Entries in this exhibit", fmt(entries.length)), kv("Entries this scan recorded", fmt(total))])])),
      tl.node,
      card("Honest footprint disclosure", para(`ForenSight never writes to, modifies, or deletes anything on the target system, and does not alter file access/modify/change timestamps of anything it reads. True zero-footprint is not always achievable, however: running this tool at all can leave OS-baseline traces outside its control, for example a Windows Prefetch entry or USBSTOR record from the media the tool ran from, or a spawned helper process's own PID lifespan. Rather than pretend those don't happen, every one is logged below (${countPhrase}) with a timestamp, the module responsible, and a plain-language explanation of exactly what occurred.`)),
      footprintLog(entries, total, meta.HostOs),
    ]));
  requestAnimationFrame(() => tl.draw());
  let t; const onr = () => { clearTimeout(t); t = setTimeout(() => tl.draw(), 120); }; window.addEventListener("resize", onr);
  return { unmount() { window.removeEventListener("resize", onr); tipHide(); } };
}
