import { makeColumnsResizable } from "./resizable-table.js";
import { el, fmtDateTimeUtc, fmtDuration, fmtInstantZone, displayZoneName, hasDisplayZone, isUtcDisplayZone } from "./dom.js";
import { chartCard, emptyChartCard } from "./kebab.js";
import { countFootprintByKind, footprintElapsedMinutes, footprintCumulative } from "./data.js";
import { renderFootprintDoughnut, renderFootprintPolar, renderFootprintBar, renderTimelineScatter, renderTimelineStepped } from "./charts.js";

const KIND_ORDER = ["CliChild", "Elevation", "TargetMount", "Network", "Other"];
const KIND_TOKEN = ["accent-cyan", "secondary-violet", "warning-amber", "success-emerald", "low-slate"];
const KIND_LABEL = {
  CliChild: "CLI child process",
  Elevation: "Elevation used",
  TargetMount: "Target mount",
  Network: "Network egress",
  Other: "Other side effect",
};

function kindBadge(kind) {
  // CSS vars, not baked hex, so the badge follows a live theme change (same slots as categoricalSeriesColors).
  const color = `var(--color-${KIND_TOKEN[KIND_ORDER.indexOf(kind) % 5] ?? "low-slate"})`;
  return el(
    "span",
    { class: "text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full inline-flex items-center gap-1.5", style: `color:${color}; background:color-mix(in srgb, ${color} 13%, transparent); border:1px solid color-mix(in srgb, ${color} 33%, transparent);` },
    Object.hasOwn(KIND_LABEL, kind) ? KIND_LABEL[kind] : kind
  );
}

/** One labelled line inside an expanded footprint row — same two-column
 * label/value shape the facts tables' detail rows use, wrapped and selectable
 * rather than truncated. */
function detailField(label, value) {
  return el("div", { class: "grid grid-cols-[160px_1fr] gap-3 py-1.5 border-b border-border-rest/40 last:border-0" }, [
    el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted pt-0.5" }, label),
    el("div", { class: "text-[13px] text-text-secondary break-words whitespace-pre-wrap" }, value ?? "—"),
  ]);
}

function metaRow(label, value) {
  return el("div", { class: "flex items-baseline justify-between gap-4 py-1.5 border-b border-border-rest last:border-0" }, [
    el("span", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted shrink-0" }, label),
    el("span", { class: "text-[13px] text-text-secondary mono text-right break-words min-w-0" }, value ?? "—"),
  ]);
}

function metadataCard(meta) {
  const modulesListed = Array.isArray(meta.ModulesRunCollectors) ? meta.ModulesRunCollectors : Array.isArray(meta.ModulesRun) ? meta.ModulesRun : [];
  // Superseded/unentitled modules are listed so the report names them, but they did not run.
  const modulesRun = modulesListed.filter((m) => !m.NotRun);
  const notRun = modulesListed.length - modulesRun.length;
  return el("div", { class: "glass-card p-5" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary mb-3" }, "Scan metadata"),
    el("div", { class: "grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-1" }, [
      metaRow("Tool version", meta.ToolVersion),
      metaRow("Installed version", meta.InstalledVersion),
      metaRow("Version pointer", meta.VersionPointerState),
      metaRow("Case number", meta.CaseNumber),
      meta.DisplayTimeZone ? metaRow("Report time zone", hasDisplayZone() ? displayZoneName()
        : `${meta.DisplayTimeZone} was chosen, but this browser does not know it — times are shown in UTC`) : null,
      metaRow("Scan start (UTC)", fmtDateTimeUtc(meta.ScanStartUtc)),
      hasDisplayZone() && !isUtcDisplayZone() ? metaRow(`Scan start (${meta.DisplayTimeZone})`, fmtInstantZone(meta.ScanStartUtc)) : null,
      metaRow("Scan end (UTC)", fmtDateTimeUtc(meta.ScanEndUtc)),
      metaRow("Duration", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)),
      metaRow("Host OS", meta.HostOs),
      metaRow("Privilege level", meta.PrivilegeLevel),
      metaRow("Target scanned", meta.TargetPath),
      metaRow("Scan template", meta.ScanTemplateId ?? "None — modules selected individually"),
      metaRow("Items processed", meta.ItemsProcessed == null ? null : String(meta.ItemsProcessed)),
      metaRow("Modules run", String(modulesRun.length)),
      notRun > 0 ? metaRow("Modules selected but not run", String(notRun)) : null,
    ]),
  ]);
}

const SETTING_STATE_STYLE = {
  On: "text-accent-cyan border-accent-cyan/50 bg-accent-cyan/10",
  "On (inert)": "text-warning-amber border-warning-amber/50 bg-warning-amber/10",
  Off: "text-text-muted border-border-rest bg-bg-tertiary",
};

function settingStateBadge(state) {
  const style = Object.hasOwn(SETTING_STATE_STYLE, state) ? SETTING_STATE_STYLE[state] : SETTING_STATE_STYLE.Off;
  return el(
    "span",
    { class: `text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full inline-flex items-center border whitespace-nowrap ${style}` },
    state
  );
}

function settingsCard(meta) {
  const settings = Array.isArray(meta.Settings) ? meta.Settings : [];

  const body =
    settings.length === 0
      ? [el("p", { class: "text-[13px] text-warning-amber" }, "No scan settings were recorded for this scan — this report cannot state which collection options were enabled or disabled.")]
      : [
          el("div", { class: "overflow-x-auto rounded-lg border border-border-rest" }, [
            el("table", { class: "w-full text-[14px]", style: "table-layout:fixed" }, [
              el("colgroup", {}, [el("col", { style: "width:300px" }), el("col", { style: "width:120px" }), el("col", {})]),
              el("thead", {}, [
                el("tr", { class: "text-left border-b border-border-rest" }, [
                  el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Setting"),
                  el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "State"),
                  el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "What this means for this report"),
                ]),
              ]),
              el(
                "tbody",
                {},
                settings.map((s) =>
                  el("tr", { class: "border-b border-border-rest/60 align-top" }, [
                    el("td", { class: "px-3 py-2 text-[13px] text-text-primary break-words" }, s.Name),
                    el("td", { class: "px-3 py-2" }, settingStateBadge(s.State)),
                    el("td", { class: "px-3 py-2 text-[13px] text-text-secondary break-words" }, s.Note),
                  ])
                )
              ),
            ]),
          ]),
        ];

  return el("div", { class: "glass-card p-5" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary mb-1" }, "Scan settings"),
    el(
      "p",
      { class: "text-[13px] text-text-secondary leading-relaxed mb-3" },
      "The collection options listed below are shown with the state they were actually in for this scan — " +
        "including the ones that were OFF. This table is NOT the complete command line, and must not be read " +
        "as one: two further options this build accepts are not yet recorded here — the known-bad hashset " +
        "sidecar (which, when a hashset is loaded, additionally reads and hashes matched file bodies) and " +
        "persistent search-index export with its key source. Consult the footprint log and the run's own " +
        "command line for those. An option shown as Off was never attempted, so nothing in this " +
        "report may be read as a finding about it: “nothing of that kind was found” and “the tool never " +
        "looked for it” are different statements, and this table is what tells them apart. An option shown " +
        "as On (inert) was requested by the operator but could do nothing on this host or in this mode, for " +
        "the reason given in its own row. Secrets and credentials the operator supplied (licence file paths, " +
        "index passphrases) are deliberately excluded — this table lists settings, never key material."
    ),
    ...body,
  ]);
}

function integrityStatementCard() {
  return el("div", { class: "glass-card p-5 flex items-start gap-3" }, [
    el("span", { class: "text-success-emerald text-[18px] leading-none mt-0.5", "aria-hidden": "true" }, "✓"),
    el("div", {}, [
      el("h2", { class: "text-[18px] font-semibold text-text-primary mb-2" }, "Integrity statement"),
      el(
        "p",
        { class: "text-[13px] text-text-secondary leading-relaxed" },
        "This report was generated from an ephemeral, in-memory, read-only forensic scan. No file, " +
          "registry key, or timestamp on the target system was modified, created, or deleted by data " +
          "collection. Unavoidable side effects the scan process itself caused (spawned child processes, " +
          "elevation use, network egress) are enumerated verbatim below, not omitted."
      ),
    ]),
  ]);
}

/** What sits beside this report and how a reviewer re-checks every byte of it. */
function outputFilesCard(meta) {
  const manifest = meta.HashManifestFile;
  const para = (text) => el("p", { class: "text-[13px] text-text-secondary leading-relaxed" }, text);
  return el("div", { class: "glass-card p-5 space-y-2" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary mb-1" }, "Output files and verification"),
    para(meta.CaseDatabaseFile
      ? `${meta.CaseDatabaseFile} (${Number(meta.CaseDatabaseBytes ?? 0).toLocaleString()} bytes) is a SQLite copy of this run's final fact list, ` +
        "the same facts as facts.json, written only into this report folder. The scan's working store stayed in memory and was discarded."
      : "No case database was exported for this run; facts.json is the complete record."),
    manifest
      ? para(`The run writes ${manifest} last, after this report: the SHA-256 of every other file in this report folder (report.html, facts.json, footprint.json` +
          `${meta.CaseDatabaseFile ? `, ${meta.CaseDatabaseFile}` : ""}, and anything carved or extracted). It does not list itself, and a file it ` +
          "could not hash appears as an UNREADABLE line with the reason. This report cannot confirm the manifest was written; if it is absent, " +
          "the run could not write it. To verify the folder has not changed, run from inside it:")
      : para("No hash manifest was written for this run."),
    manifest ? el("p", { class: "mono text-[13px] text-text-primary" }, `shasum -a 256 -c ${manifest}`) : null,
    manifest ? para("Linux: sha256sum -c " + manifest + ". Windows PowerShell: compare Get-FileHash -Algorithm SHA256 <file> with the line for that file.") : null,
  ]);
}

function elevationNotesCard(elevationEntries) {
  const body =
    elevationEntries.length === 0
      ? [el("p", { class: "text-[13px] text-success-emerald" }, "✓ No elevated privilege was used at any point during this scan.")]
      : [
          el(
            "p",
            { class: "text-[13px] text-text-secondary leading-relaxed mb-3" },
            `Elevated privilege was in effect for ${elevationEntries.length} recorded event(s) during this scan, listed verbatim in scan order:`
          ),
          el(
            "ul",
            { class: "space-y-2" },
            elevationEntries.map((entry) =>
              el("li", { class: "text-[13px] text-text-secondary border-l-2 border-warning-amber/50 pl-3" }, [
                el("span", { class: "mono text-[12px] text-text-muted mr-2" }, fmtDateTimeUtc(entry.TimestampUtc)),
                entry.Detail,
              ])
            )
          ),
        ];
  return el("div", { class: "glass-card p-5" }, [el("h2", { class: "text-[18px] font-semibold text-text-primary mb-3" }, "Elevation notes"), ...body]);
}

// `shownCount` is what this exhibit lists; `totalCount` is what footprint.json on disk holds. They
// differ once FootprintBudget collapses a repeated template, and the difference has to be stated —
// the same exhibit-vs-complete honesty FactsFileFactCount already carries for facts.json.
function disclosureCard(shownCount, totalCount) {
  const total = Number.isFinite(totalCount) && totalCount > shownCount ? totalCount : shownCount;
  const countPhrase =
    total > shownCount
      ? `${total} entrie(s) this scan, of which this exhibit lists ${shownCount} — where one disclosure repeated more than ` +
        "50 times, its first and last occurrence are shown verbatim with one aggregated count-only line standing in for the " +
        `rest, and footprint.json in this same folder holds all ${total} individually`
      : `${shownCount} entrie(s) this scan`;
  return el("div", { class: "glass-card p-5" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary mb-2" }, "Honest footprint disclosure"),
    el(
      "p",
      { class: "text-[13px] text-text-secondary leading-relaxed" },
      "ForenSight never writes to, modifies, or deletes anything on the target system, and does not " +
        "alter file access/modify/change timestamps of anything it reads. True zero-footprint is not " +
        "always achievable, however: running this tool at all can leave OS-baseline traces outside its " +
        "control — for example a Windows Prefetch entry or USBSTOR record from the media the tool ran " +
        "from, or a spawned helper process's own PID lifespan. Rather than pretend those don't happen, " +
        `every one is logged below (${countPhrase}) with a timestamp, the module ` +
        "responsible, and a plain-language explanation of exactly what occurred."
    ),
  ]);
}

function footprintLogTable(entries) {
  if (!entries || entries.length === 0) {
    return el("div", { class: "glass-card p-5" }, [
      el("h2", { class: "text-[18px] font-semibold text-text-primary mb-2" }, "Footprint log"),
      el("p", { class: "text-[13px] text-success-emerald" }, "✓ No side effects were recorded for this scan."),
    ]);
  }

  const thead = el("thead", {}, [
    el("tr", { class: "text-left border-b border-border-rest" }, [
      el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Timestamp (UTC)"),
      el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Kind"),
      el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Module"),
      el("th", { class: "px-3 py-2 text-[12px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Detail"),
    ]),
  ]);
  // Click-to-expand, identical in behaviour to the facts tables (facts-table.js
  // `detailRow`): Detail entries run to several sentences, so the Detail column
  // used to force a horizontal scroll to read a single row. Truncated to one
  // line by default, full text on click. The value itself is never altered —
  // this is display only, and `el` sets textContent, never innerHTML.
  const rows = entries.flatMap((entry) => {
    const detail = el("tr", { class: "footprint-detail-row hidden border-b border-border-rest/60" }, [
      el("td", { class: "px-4 py-3", colspan: "4" }, [
        el("div", { class: "space-y-0.5" }, [
          detailField("Timestamp (UTC)", fmtDateTimeUtc(entry.TimestampUtc)),
          detailField("Kind", Object.hasOwn(KIND_LABEL, entry.Kind) ? KIND_LABEL[entry.Kind] : entry.Kind),
          detailField("Module", entry.ModuleId),
          detailField("Detail", entry.Detail),
        ]),
      ]),
    ]);

    const row = el("tr", { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30 cursor-pointer" }, [
      el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary truncate" }, fmtDateTimeUtc(entry.TimestampUtc)),
      el("td", { class: "px-3 py-1.5 overflow-hidden" }, kindBadge(entry.Kind)),
      el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary truncate", title: entry.ModuleId ?? "" }, entry.ModuleId),
      el("td", { class: "px-3 py-1.5 text-[14px] text-text-secondary" }, [el("div", { class: "truncate" }, entry.Detail)]),
    ]);

    // Skipped while the user has an active text selection, so copying a
    // truncated value's text doesn't also toggle the row shut on mouse-up.
    row.addEventListener("click", () => {
      if (window.getSelection().toString()) return;
      detail.classList.toggle("hidden");
    });

    row._search = [fmtDateTimeUtc(entry.TimestampUtc), KIND_LABEL[entry.Kind] ?? entry.Kind, entry.ModuleId, entry.Detail].join(" ").toLowerCase();
    row._detail = detail;
    return [row, detail];
  });
  const tbody = el("tbody", {}, rows);

  const summary = el("p", { class: "text-[12px] text-text-muted mb-2", "aria-live": "polite" }, `Showing ${entries.length.toLocaleString()} of ${entries.length.toLocaleString()} entries.`);
  const search = el("input", {
    type: "search",
    name: "footprint-search",
    autocomplete: "off",
    placeholder: "Search the footprint log…",
    "aria-label": "Search the footprint log",
    class: "hover-glow no-print w-full sm:w-80 bg-bg-tertiary/40 border border-border-rest rounded-lg px-3 py-2 text-[13px] text-text-primary placeholder:text-text-muted mb-2",
    onInput: (e) => {
      const q = e.target.value.trim().toLowerCase();
      let shown = 0;
      for (const row of rows) {
        if (!row._detail) continue;
        const hit = q === "" || row._search.includes(q);
        row.classList.toggle("hidden", !hit);
        if (!hit) row._detail.classList.add("hidden");
        if (hit) shown++;
      }
      summary.textContent = `Showing ${shown.toLocaleString()} of ${entries.length.toLocaleString()} entries.`;
    },
  });

  // Explicit widths on every <col> and on the table itself: what makes table-layout:fixed clip a long
  // cell instead of letting it spill into its neighbour, and what makeColumnsResizable needs.
  const widths = [190, 170, 240, 760];
  const cols = widths.map((w) => el("col", { style: `width:${w}px` }));
  const table = el("table", { class: "text-[14px]", style: `table-layout:fixed;width:${widths.reduce((a, b) => a + b)}px;min-width:100%` }, [
    el("colgroup", {}, cols),
    thead,
    tbody,
  ]);
  makeColumnsResizable(table, thead.rows[0], cols);

  return el("div", { class: "glass-card p-5" }, [
    el("div", { class: "flex items-center gap-2 mb-1" }, [
      el("h2", { class: "text-[18px] font-semibold text-text-primary" }, "Footprint log"),
      el("span", { class: "mono text-[12px] px-2 py-0.5 rounded-full border border-border-rest text-text-muted" }, entries.length.toLocaleString()),
    ]),
    el(
      "p",
      { class: "text-[13px] text-text-secondary leading-relaxed mb-3" },
      "Every unavoidable side effect the scan process itself caused on the host, recorded in the exact " +
        "order it occurred — presented verbatim, unsorted and unfiltered, for court-defensibility. " +
        "Select any row to read its full entry."
    ),
    search,
    summary,
    el("div", { class: "overflow-x-auto rounded-lg border border-border-rest" }, [table]),
  ]);
}

/** Scan Integrity view (UI.md §4 v2.1): owns ALL meta-prose — honest
 * disclosure, footprint log table, footprint charts, integrity statement,
 * elevation notes. None of this appears inline in Dashboard or sub-module
 * views. Always the last sidebar entry, and the last section in print order. */
export function renderScanIntegrity(container, { scanMetadata, footprintEntries }) {
  const meta = scanMetadata ?? {};

  container.appendChild(el("h1", { class: "text-[24px] font-semibold text-text-primary mb-1" }, "Scan Integrity"));
  container.appendChild(
    el("p", { class: "text-[13px] text-text-secondary mb-5" }, "Scan metadata, the honest-footprint disclosure, and the verbatim record of every side effect this scan itself caused.")
  );

  const stack = el("div", { class: "space-y-4" });
  stack.appendChild(metadataCard(meta));
  stack.appendChild(settingsCard(meta));
  stack.appendChild(integrityStatementCard());
  stack.appendChild(outputFilesCard(meta));
  stack.appendChild(elevationNotesCard(footprintEntries.filter((e) => e.Kind === "Elevation")));

  const countsInOrder = countFootprintByKind(footprintEntries);
  const hasKindData = countsInOrder.some(([, n]) => n > 0);
  const kindCard = !hasKindData
    ? emptyChartCard("Footprint entries by kind", "No footprint entries this scan.")
    : chartCard({
        title: "Footprint entries by kind",
        heightPx: 240,
        structures: [
          { id: "doughnut", label: "Doughnut" },
          { id: "polar", label: "Polar area" },
          { id: "bar", label: "Bar" },
        ],
        render: (id, canvas) => {
          if (id === "polar") return renderFootprintPolar(canvas, countsInOrder);
          if (id === "bar") return renderFootprintBar(canvas, countsInOrder);
          return renderFootprintDoughnut(canvas, countsInOrder);
        },
      });

  const startUtc = meta.ScanStartUtc ?? footprintEntries[0]?.TimestampUtc;
  const endUtc = meta.ScanEndUtc ?? footprintEntries.at(-1)?.TimestampUtc ?? startUtc;
  const durationMinutes = startUtc && endUtc ? Math.max((new Date(endUtc) - new Date(startUtc)) / 60000, 0.5) : 1;
  const elapsedEntries = footprintElapsedMinutes(footprintEntries, startUtc);
  const timelineCard =
    footprintEntries.length === 0
      ? emptyChartCard("Footprint timeline", "No footprint entries to plot.")
      : chartCard({
          title: "Footprint timeline",
          heightPx: 240,
          structures: [
            { id: "scatter", label: "Scatter (by kind)" },
            { id: "stepped", label: "Cumulative stepped line" },
          ],
          render: (id, canvas) => {
            if (id === "stepped") return renderTimelineStepped(canvas, footprintCumulative(elapsedEntries), durationMinutes);
            return renderTimelineScatter(canvas, elapsedEntries, durationMinutes);
          },
        });

  stack.appendChild(el("div", { class: "grid grid-cols-1 lg:grid-cols-2 gap-4" }, [kindCard.el ?? kindCard, timelineCard.el ?? timelineCard]));
  stack.appendChild(disclosureCard(footprintEntries.length, meta.FootprintEntryTotalCount));
  stack.appendChild(footprintLogTable(footprintEntries));

  container.appendChild(stack);

  kindCard.mount?.();
  timelineCard.mount?.();
}
