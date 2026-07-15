import { el, fmtDateTimeUtc } from "./dom.js";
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
    {
      class: "text-[10px] font-medium uppercase tracking-[0.5px] px-2 py-0.5 rounded-full inline-flex items-center gap-1.5",
      style: `color:${color}; background:${color}22; border:1px solid ${color}55;`,
    },
    Object.hasOwn(KIND_LABEL, kind) ? KIND_LABEL[kind] : kind
  );
}

/** Footprint log — verbatim, chronological, court-defensibility framing
 * (Planning.md §4 / §0.2). This is the tool's own honesty mechanism: every
 * unavoidable side effect it caused on the host, in the order it happened,
 * never re-sorted or filtered by the report. */
export function renderFootprintLog(container, entries) {
  const intro = el("div", { class: "glass-card p-5 space-y-3" }, [
    el("h2", { class: "text-[16px] font-semibold text-text-primary" }, "Footprint log"),
    el(
      "p",
      { class: "text-[12px] text-text-secondary leading-relaxed" },
      "Every unavoidable side effect the scan process itself caused on the host — a spawned child " +
        "process, an elevation request, an outbound network call — recorded in the exact order it " +
        "occurred. This table is presented verbatim, unsorted and unfiltered, for court-defensibility: " +
        "it is the tool's own record of what it did to the system, not a summary."
    ),
  ]);

  if (!entries || entries.length === 0) {
    intro.appendChild(el("p", { class: "text-[12px] text-success-emerald mt-2" }, "✓ No side effects were recorded for this scan."));
    container.appendChild(intro);
    return;
  }

  const thead = el("thead", {}, [
    el("tr", { class: "text-left border-b border-border-rest" }, [
      el("th", { class: "px-3 py-2 text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Timestamp (UTC)"),
      el("th", { class: "px-3 py-2 text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Kind"),
      el("th", { class: "px-3 py-2 text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Module"),
      el("th", { class: "px-3 py-2 text-[11px] uppercase tracking-[0.5px] text-text-muted font-medium" }, "Detail"),
    ]),
  ]);

  const tbody = el(
    "tbody",
    {},
    entries.map((entry) =>
      el("tr", { class: "border-b border-border-rest/60 hover:bg-bg-tertiary/30" }, [
        el("td", { class: "px-3 py-1.5 mono text-[12px] text-text-secondary whitespace-nowrap" }, fmtDateTimeUtc(entry.TimestampUtc)),
        el("td", { class: "px-3 py-1.5" }, kindBadge(entry.Kind)),
        el("td", { class: "px-3 py-1.5 mono text-[12px] text-text-secondary whitespace-nowrap" }, entry.ModuleId),
        el("td", { class: "px-3 py-1.5 text-[12px] text-text-secondary" }, entry.Detail),
      ])
    )
  );

  const table = el("div", { class: "overflow-x-auto rounded-lg border border-border-rest mt-4" }, [
    el("table", { class: "w-full text-[12px]" }, [thead, tbody]),
  ]);

  container.appendChild(intro);
  container.appendChild(table);
}

/** Honest-footprint disclosure block — Planning.md §4's "honest footprint
 * disclosure" rule stated in plain language for the report's reader, not just
 * implied by the log table above. */
export function renderFootprintDisclosure(container, footprintCount) {
  const card = el("div", { class: "glass-card p-5 space-y-2" }, [
    el("h2", { class: "text-[16px] font-semibold text-text-primary" }, "Honest footprint disclosure"),
    el(
      "p",
      { class: "text-[12px] text-text-secondary leading-relaxed" },
      "ForenSight never writes to, modifies, or deletes anything on the target system, and does not " +
        "alter file access/modify/change timestamps of anything it reads. True zero-footprint is not " +
        "always achievable, however: running this tool at all can leave OS-baseline traces outside its " +
        "control — for example a Windows Prefetch entry or USBSTOR record from the media the tool ran " +
        "from, or a spawned helper process's own PID lifespan. Rather than pretend those don't happen, " +
        `every one is logged above (${footprintCount} entrie(s) this scan) with a timestamp, the ` +
        "module responsible, and a plain-language explanation of exactly what occurred."
    ),
  ]);
  container.appendChild(card);
}
