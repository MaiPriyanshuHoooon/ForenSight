import { el, fmtDateTimeUtc, fmtDuration, fmtN } from "./dom.js";
import { subArtifactBrief } from "./sub-artifact-brief.js";

/** Gateway #7 (docs/gateways/ram-acquisition.md) §6 Q5 — the RAM Capture
 * Manifest is a single structured record (fixed fields), not a bag of many
 * facts sharing a schema, so it gets a dedicated detail card here instead of
 * facts-table.js's generic column-table renderer. Wired in main.js's
 * buildViews: this sub-artifact's Level-3 view renders this card, everything
 * else (including the macOS logical volatile-state sub-artifacts this same
 * module also emits — Memory Statistics/Pressure/Swap/etc.) still goes
 * through the normal generic table. */

const MODULE_ID = "crossplatform.ramacquisition";
const SUB_ARTIFACT = "RAM Capture Manifest";

export function isRamManifestSubArtifact(moduleId, subArtifact) {
  return moduleId === MODULE_ID && subArtifact === SUB_ARTIFACT;
}

export function fmtBytes(byteCountStr) {
  const n = Number(byteCountStr);
  if (!Number.isFinite(n) || n < 0) return null;
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${i === 0 ? v : v.toFixed(2)} ${units[i]} (${fmtN(n)} bytes)`;
}

function ramSizeIsFallback(fields) {
  return (fields.physical_ram_source ?? "").includes("FALLBACK");
}

function boolLabel(value) {
  if (value === "true") return "Yes";
  if (value === "false") return "No";
  return "—";
}

/** Relative paths from the C# side use `Path.GetRelativePath`, which emits
 * `\` segments on Windows — the browser needs `/`. Each segment is
 * percent-encoded independently (never the whole string, which would encode
 * the separators themselves) so a filename with spaces/unicode still forms a
 * valid href. `relative_path` is tool-generated, not attacker-controlled, but
 * this still goes through the same "never hand-build a URL by string-pasting
 * raw text" discipline export.js's Blob URLs follow. */
export function relativeHref(relativePath) {
  return "./" + relativePath.split(/[\\/]/).map(encodeURIComponent).join("/");
}

/** Stacked label/value row — full value, wraps normally, never truncated
 * (this is a 5-15 row detail card, not a dense table). Returns null for an
 * absent value so callers can splice results straight into an `el()`
 * children array (dom.js's `el` already skips null/false children). */
function row(label, value, { mono = false, valueClass = "text-text-secondary" } = {}) {
  if (value == null || value === "") return null;
  return el("div", { class: "grid grid-cols-1 sm:grid-cols-[220px_1fr] gap-0.5 sm:gap-3 py-2 border-b border-border-rest/60 last:border-0" }, [
    el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted pt-0.5" }, label),
    el("span", { class: `text-[13px] break-all whitespace-pre-wrap ${mono ? "mono" : ""} ${valueClass}` }, value),
  ]);
}

/** The acquirer's mechanism, written by the C# side as one "Label: value" per line, renders as an
 * aligned key/value list; anything else (an older report's prose) falls back to a plain row. */
function mechanismRow(mechanism) {
  const lines = (mechanism ?? "").split("\n").filter(Boolean);
  if (lines.length < 2 || !lines.every((l) => l.includes(": "))) return row("Mechanism", mechanism, { valueClass: "text-text-primary" });
  return el("div", { class: "grid grid-cols-1 sm:grid-cols-[220px_1fr] gap-0.5 sm:gap-3 py-2 border-b border-border-rest/60" }, [
    el("span", { class: "text-[11px] uppercase tracking-[0.5px] text-text-muted pt-0.5" }, "Mechanism"),
    el(
      "dl",
      { class: "grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-[13px]" },
      lines.flatMap((l) => {
        const i = l.indexOf(": ");
        return [
          el("dt", { class: "flex items-center gap-2 text-text-muted" }, [el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }), l.slice(0, i)]),
          el("dd", { class: "text-text-primary" }, l.slice(i + 2)),
        ];
      })
    ),
  ]);
}

function statusPill(degraded) {
  const cls = degraded
    ? "text-warning-amber border-warning-amber/40 bg-warning-amber/10"
    : "text-success-emerald border-success-emerald/40 bg-success-emerald/10";
  return el("span", { class: `text-[11px] font-medium uppercase tracking-[0.5px] px-2.5 py-1 rounded-full border ${cls}` }, degraded ? "Degraded / Unsupported" : "Captured");
}

function kernelPill(driverLoaded) {
  if (!driverLoaded) return null;
  return el(
    "span",
    { class: "text-[11px] font-medium uppercase tracking-[0.5px] px-2.5 py-1 rounded-full border text-warning-amber border-warning-amber/40 bg-warning-amber/10" },
    "Kernel code loaded"
  );
}

function renderRamManifestCard(fact) {
  const f = fact.Fields ?? {};
  const degraded = f.degraded === "true";
  const driverLoaded = f.driver_or_module_loaded === "true";
  // Backend joins PartialDumps with "; " into one string (Fact.Fields is
  // Dictionary<string,string?> — no arrays in the wire format); split back
  // out for a real list. Only ever populated on a degraded Windows minidump
  // consolation (MemoryAcquirerRunner.BuildMinidumpOutcome).
  const partialDumps = f.partial_dumps ? f.partial_dumps.split("; ").filter(Boolean) : [];

  const body = [
    el("div", { class: "flex flex-wrap items-center gap-2 mb-4" }, [
      el("h2", { class: "text-[18px] font-semibold text-text-primary mr-1" }, "RAM Capture Manifest"),
      statusPill(degraded),
      kernelPill(driverLoaded),
    ]),
  ];

  if (degraded) {
    body.push(
      el("div", { class: "rounded-lg border border-warning-amber/40 bg-warning-amber/10 p-4 mb-4" }, [
        el("p", { class: "text-[13px] font-medium text-warning-amber mb-1" }, "No full physical RAM image was produced."),
        el("p", { class: "text-[13px] text-text-secondary leading-relaxed" }, f.degraded_reason || "Reason not recorded."),
      ])
    );
    if (partialDumps.length > 0) {
      body.push(
        el("div", { class: "mb-4" }, [
          el("h3", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted mb-2" }, "Partial process minidumps — NOT full physical RAM"),
          el(
            "ul",
            { class: "space-y-1.5" },
            partialDumps.map((d) => el("li", { class: "mono text-[12px] text-text-secondary break-all border-l-2 border-warning-amber/50 pl-3" }, d))
          ),
        ])
      );
    }
  }

  body.push(
    el("div", {}, [
      row("Host OS", f.os),
      mechanismRow(f.mechanism),
      row("Format", f.format),
      row(ramSizeIsFallback(f) ? "RAM size on host (lower-bound estimate)" : "Physical RAM on host", fmtBytes(f.physical_ram_bytes)),
      row("RAM size probe", f.physical_ram_source, { mono: true }),
      row("Elevated at capture time", boolLabel(f.elevated)),
      row("Kernel driver/module loaded", boolLabel(f.driver_or_module_loaded)),
      row("Acquire start (UTC)", fmtDateTimeUtc(f.acquire_start_utc)),
      row("Acquire end (UTC)", fmtDateTimeUtc(f.acquire_end_utc)),
      row("Duration", fact.Fields ? fmtDuration(f.acquire_start_utc, f.acquire_end_utc) : null),
    ])
  );

  // Hash/size/download block: only for a real, non-degraded capture. Backend
  // invariant (MemoryAcquirerRunner): every degraded outcome carries a null
  // destination_path/byte_count/sha256/md5 — this `!degraded` guard is belt-
  // and-suspenders on top of that, never trusting the shape client-side alone.
  if (!degraded) {
    body.push(
      el("div", { class: "mt-1" }, [
        row("Filename", f.filename, { mono: true }),
        row("Byte size", fmtBytes(f.byte_count)),
        row("SHA-256", f.sha256, { mono: true }),
        row("MD5", f.md5, { mono: true }),
        row("Destination path (absolute — source of truth)", f.destination_path, { mono: true }),
        row("Relative path (from this report's folder)", f.relative_path, { mono: true }),
      ])
    );

    if (f.relative_path) {
      body.push(
        el("div", { class: "mt-4" }, [
          el(
            "a",
            {
              href: relativeHref(f.relative_path),
              download: f.filename || "",
              class: "hover-glow inline-flex items-center gap-2 px-4 py-2 rounded-lg border border-accent-cyan/50 text-accent-cyan text-[13px] font-medium bg-accent-cyan/10",
            },
            `⬇ Download memory image (${f.filename ?? f.relative_path})`
          ),
          el(
            "p",
            { class: "text-[11px] text-text-muted mt-2 leading-relaxed" },
            "Resolves against this report's own folder — works when report.html and the image sit on the same output folder/USB. " +
              "If they are on different media the link may 404; the absolute destination path above is the source of truth."
          ),
        ])
      );
    }
  }

  body.push(
    el("div", { class: "mt-4 pt-4 border-t border-border-rest" }, [
      el("h3", { class: "text-[12px] uppercase tracking-[0.5px] text-text-muted mb-1" }, "Footprint disclosure"),
      el("p", { class: "text-[13px] text-text-secondary leading-relaxed" }, f.footprint_disclosure || "—"),
    ])
  );

  return el("div", { class: "glass-card p-5" }, body);
}

/** Level-3 view for the RAM Capture Manifest sub-artifact — drop-in
 * replacement for facts-table.js's renderSubModuleView for this one
 * sub-artifact (main.js branches on isRamManifestSubArtifact). Renders one
 * card per manifest fact (normally exactly one per scan). */
export function renderRamManifestView(container, { moduleName, subArtifact, facts }) {
  container.appendChild(
    el("div", { class: "flex flex-wrap items-center gap-2 mb-1" }, [el("h1", { class: "text-[30px] font-semibold text-text-primary" }, subArtifact)])
  );
  container.appendChild(
    el("div", { class: "mb-4 flex items-center gap-2 text-[12px] text-text-muted" }, [el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }), moduleName])
  );
  const brief = subArtifactBrief(subArtifact);
  if (brief) container.appendChild(brief);

  if (facts.length === 0) {
    container.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "No capture manifest recorded for this scan."));
    return;
  }

  container.appendChild(el("div", { class: "space-y-4" }, facts.map(renderRamManifestCard)));
}
