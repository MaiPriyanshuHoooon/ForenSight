import { el, fmtDateTimeUtc, fmtDuration } from "./dom.js";
import { chartCard, emptyChartCard } from "./kebab.js";
import { countFootprintByKind, footprintElapsedMinutes, footprintCumulative } from "./data.js";
import { renderFootprintDoughnut, renderFootprintPolar, renderFootprintBar, renderTimelineScatter, renderTimelineStepped } from "./charts.js";
import { categoricalSeriesColors } from "./theme.js";

const KIND_ORDER = ["CliChild", "Elevation", "Network", "Other"];
const KIND_LABEL = {
  CliChild: "CLI child process",
  Elevation: "Elevation used",
  Network: "Network egress",
  Other: "Other side effect",
};

function kindBadge(kind) {
  const color = categoricalSeriesColors()[KIND_ORDER.indexOf(kind) % 5] ?? "#64748b";
  return el(
    "span",
    { class: "text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full inline-flex items-center gap-1.5", style: `color:${color}; background:${color}22; border:1px solid ${color}55;` },
    Object.hasOwn(KIND_LABEL, kind) ? KIND_LABEL[kind] : kind
  );
}

function metaRow(label, value) {
  return el("div", { class: "flex items-baseline justify-between gap-4 py-1.5 border-b border-border-rest last:border-0" }, [
    el("span", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted" }, label),
    el("span", { class: "text-[13px] text-text-secondary mono text-right" }, value ?? "—"),
  ]);
}

function metadataCard(meta) {
  const modulesRun = Array.isArray(meta.ModulesRun) ? meta.ModulesRun : [];
  return el("div", { class: "glass-card p-5" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary mb-3" }, "Scan metadata"),
    el("div", { class: "grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-1" }, [
      metaRow("Tool version", meta.ToolVersion),
      metaRow("Scan start (UTC)", fmtDateTimeUtc(meta.ScanStartUtc)),
      metaRow("Scan end (UTC)", fmtDateTimeUtc(meta.ScanEndUtc)),
      metaRow("Duration", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)),
      metaRow("Host OS", meta.HostOs),
      metaRow("Privilege level", meta.PrivilegeLevel),
      metaRow("Modules run", String(modulesRun.length)),
    ]),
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

function disclosureCard(footprintCount) {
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
        `every one is logged below (${footprintCount} entrie(s) this scan) with a timestamp, the module ` +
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
  const tbody = el(
    "tbody",
    {},
    entries.map((entry) =>
      el("tr", { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30" }, [
        el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary whitespace-nowrap" }, fmtDateTimeUtc(entry.TimestampUtc)),
        el("td", { class: "px-3 py-1.5" }, kindBadge(entry.Kind)),
        el("td", { class: "px-3 py-1.5 mono text-[13px] text-text-secondary whitespace-nowrap" }, entry.ModuleId),
        el("td", { class: "px-3 py-1.5 text-[14px] text-text-secondary" }, entry.Detail),
      ])
    )
  );

  return el("div", { class: "glass-card p-5" }, [
    el("h2", { class: "text-[18px] font-semibold text-text-primary mb-1" }, "Footprint log"),
    el(
      "p",
      { class: "text-[13px] text-text-secondary leading-relaxed mb-3" },
      "Every unavoidable side effect the scan process itself caused on the host, recorded in the exact " +
        "order it occurred — presented verbatim, unsorted and unfiltered, for court-defensibility."
    ),
    el("div", { class: "overflow-x-auto rounded-lg border border-border-rest" }, [el("table", { class: "w-full text-[14px]" }, [thead, tbody])]),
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
  stack.appendChild(integrityStatementCard());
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
  stack.appendChild(disclosureCard(footprintEntries.length));
  stack.appendChild(footprintLogTable(footprintEntries));

  container.appendChild(stack);

  kindCard.mount?.();
  timelineCard.mount?.();
}
