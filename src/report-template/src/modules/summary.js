import { el, fmtDateTimeUtc, fmtDuration } from "./dom.js";

function statTile(label, value, accentClass = "text-text-primary") {
  return el("div", { class: "glass-card hover-glow p-4 flex flex-col gap-1" }, [
    el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted" }, label),
    el("span", { class: `text-[28px] leading-none font-semibold ${accentClass}` }, String(value)),
  ]);
}

function metaRow(label, value) {
  return el("div", { class: "flex items-baseline justify-between gap-4 py-1.5 border-b border-border-rest last:border-0" }, [
    el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted" }, label),
    el("span", { class: "text-[13px] text-text-secondary mono text-right" }, value ?? "—"),
  ]);
}

/** Header: scan metadata + integrity statement (Planning.md §12.2 — the
 * report leads with this before any detail). */
export function renderHeader(container, scanMetadata) {
  const meta = scanMetadata ?? {};
  const modulesRun = Array.isArray(meta.ModulesRun) ? meta.ModulesRun : [];

  const card = el("div", { class: "glass-card p-6 space-y-5" }, [
    el("div", { class: "flex flex-wrap items-start justify-between gap-4" }, [
      el("div", {}, [
        el("h1", { class: "text-[20px] font-semibold text-text-primary" }, "ForenSight — Forensic Triage Report"),
        el("p", { class: "text-[13px] text-text-secondary mt-1" }, "On-scene digital evidence triage — generated report, read-only collection"),
      ]),
      el(
        "span",
        { class: "hover-glow px-3 py-1.5 rounded-full text-[11px] font-medium tracking-[0.5px] uppercase text-accent-cyan border border-accent-cyan/40" },
        `Tool v${meta.ToolVersion ?? "—"}`
      ),
    ]),
    el("div", { class: "grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-x-8 gap-y-1" }, [
      metaRow("Scan start (UTC)", fmtDateTimeUtc(meta.ScanStartUtc)),
      metaRow("Scan end (UTC)", fmtDateTimeUtc(meta.ScanEndUtc)),
      metaRow("Duration", fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc)),
      metaRow("Host OS", meta.HostOs),
      metaRow("Privilege level", meta.PrivilegeLevel),
      metaRow("Modules run", String(modulesRun.length)),
    ]),
    el("div", { class: "flex items-start gap-3 rounded-lg bg-bg-tertiary/40 border border-border-rest p-3" }, [
      el("span", { class: "text-success-emerald text-[16px] leading-none mt-0.5" }, "✓"),
      el(
        "p",
        { class: "text-[12px] text-text-secondary leading-relaxed" },
        "Integrity statement: this report was generated from an ephemeral, in-memory, read-only forensic scan. " +
          "No file, registry key, or timestamp on the target system was modified, created, or deleted by data " +
          "collection. Unavoidable side effects the scan process itself caused (spawned child processes, elevation " +
          "use, network egress) are enumerated verbatim in the Footprint Log section below, not omitted."
      ),
    ]),
  ]);
  container.appendChild(card);
}

export function renderKpiRow(container, { totalFacts, subArtifactCount, footprintCount, elevationCount }) {
  const row = el("div", { class: "grid grid-cols-2 lg:grid-cols-4 gap-4" }, [
    statTile("Facts collected", totalFacts),
    statTile("Sub-artifacts covered", subArtifactCount),
    statTile("Footprint entries logged", footprintCount, footprintCount > 0 ? "text-warning-amber" : "text-text-primary"),
    statTile("Elevation uses", elevationCount, elevationCount > 0 ? "text-warning-amber" : "text-success-emerald"),
  ]);
  container.appendChild(row);
}
