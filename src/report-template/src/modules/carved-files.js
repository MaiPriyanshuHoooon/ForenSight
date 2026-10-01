import { subArtifactBrief } from "./sub-artifact-brief.js";
import { el } from "./dom.js";
import { fieldLabelFor } from "./field-labels.js";
import { relativeHref } from "./ram-manifest.js";

/** Gateway #12 carving overhaul (docs/PLAN-CARVING-PRECISION.md rule 8) — the five `Recovered *` groups.
 * Every row here passed a full structural validator, so every Open link opens. The `Carving Summary`
 * sub-artifact is NOT handled here: it goes through the generic table. */

const MODULE_ID = "crossplatform.carving";
const PAGE = 120; // rows drawn per "Show more" click — a 50k-row carve must not build 50k DOM cards

export function isCarvedRecoverySubArtifact(moduleId, subArtifact) {
  return moduleId === MODULE_ID && typeof subArtifact === "string" && subArtifact.startsWith("Recovered ");
}

export function fmtSize(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  const units = ["B", "KiB", "MiB", "GiB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`;
}

function line(label, value, mono = false) {
  if (value == null || value === "") return null;
  return el("div", { class: "text-[12px] leading-snug break-all" }, [
    el("span", { class: "text-text-muted" }, `${label}: `),
    el("span", { class: `text-text-secondary ${mono ? "mono" : ""}` }, value),
  ]);
}

function openLink(f) {
  return el(
    "a",
    { href: relativeHref(f.relative_path), target: "_blank", rel: "noopener", class: "hover-glow inline-block px-2.5 py-1 rounded-md border border-accent-cyan/50 text-accent-cyan text-[12px] bg-accent-cyan/10" },
    "Open"
  );
}

/** The fields shared by every card: what it is, where it came from, how sure the name is. */
function detailLines(f) {
  const copies = Number(f.occurrence_count) > 1 ? `${f.occurrence_count} (this row is the first)` : null;
  return [
    line(fieldLabelFor("original_name"), f.original_name),
    line(fieldLabelFor("original_path"), f.original_path),
    line(fieldLabelFor("deleted_utc"), f.deleted_utc),
    line(fieldLabelFor("user_account"), f.user_account),
    line(fieldLabelFor("name_applies_to"), f.name_applies_to),
    line(fieldLabelFor("name_not_attributed"), f.name_not_attributed),
    line(fieldLabelFor("name_inside_file"), f.name_inside_file),
    line(fieldLabelFor("compressed_on"), f.compressed_on),
    line(fieldLabelFor("contents"), f.contents),
    line(fieldLabelFor("executables_inside"), f.executables_inside),
    line(fieldLabelFor("camera"), f.camera),
    line(fieldLabelFor("taken"), f.taken),
    line(fieldLabelFor("hash_match"), f.hash_match),
    line(fieldLabelFor("reassembled"), f.reassembled === "true" ? "Yes — joined from fragments, CRC-confirmed" : null),
    line(fieldLabelFor("occurrence_count"), copies),
  ];
}

function moreBlock(f) {
  const rows = [
    line("Disk Offset", f.offset, true),
    line("SHA-256", f.sha256, true),
    line("MD5", f.md5, true),
    line(fieldLabelFor("other_offsets"), f.other_offsets, true),
    line(fieldLabelFor("fragment_offsets"), f.fragment_offsets, true),
    line("Recovered File", f.relative_path, true),
    line(fieldLabelFor("name_ceiling"), f.name_ceiling),
  ].filter(Boolean);
  if (rows.length === 0) return null;
  return el("details", { class: "mt-1" }, [el("summary", { class: "text-[11px] text-text-muted cursor-pointer" }, "Evidence details"), el("div", { class: "space-y-0.5 mt-1" }, rows)]);
}

function pictureCard(f) {
  const fallback = el("div", { class: "hidden text-[11px] text-warning-amber p-3" }, "preview unavailable — report.html is not next to its carved/ folder");
  const img = el("img", { loading: "lazy", alt: f.original_name || f.format || "recovered picture", src: relativeHref(f.relative_path), class: "max-h-[160px] max-w-full object-contain" });
  img.addEventListener("error", () => { img.classList.add("hidden"); fallback.classList.remove("hidden"); });
  return el("div", { class: "glass-card p-3 flex flex-col gap-1.5" }, [
    el("div", { class: "h-[170px] flex items-center justify-center bg-black/20 rounded-md overflow-hidden" }, [img, fallback]),
    el("div", { class: "text-[12px] text-text-primary" }, [f.original_name || f.format || "Picture", f.dimensions ? ` · ${f.dimensions}` : "", fmtSize(f.size_bytes) ? ` · ${fmtSize(f.size_bytes)}` : ""].join("")),
    ...detailLines(f),
    moreBlock(f),
    el("div", { class: "pt-1" }, openLink(f)),
  ]);
}

function listRow(f) {
  return el("div", { class: "glass-card p-3 flex flex-col sm:flex-row sm:items-start gap-3" }, [
    el("div", { class: "flex-1 min-w-0 space-y-0.5" }, [
      el("div", { class: "text-[13px] text-text-primary break-all" }, [f.original_name || f.format || "Recovered file", fmtSize(f.size_bytes) ? ` · ${fmtSize(f.size_bytes)}` : ""].join("")),
      line("File Type", f.format),
      ...detailLines(f),
      moreBlock(f),
    ]),
    openLink(f),
  ]);
}

/** Level-3 view for one `Recovered *` sub-artifact: a lazy picture grid, or a compact list. */
export function renderCarvedFilesView(container, { moduleName, subArtifact, facts }) {
  const pictures = subArtifact === "Recovered Pictures";
  container.appendChild(el("h1", { class: "text-[30px] font-semibold text-text-primary mb-1" }, subArtifact));
  container.appendChild(el("div", { class: "mb-4 flex items-center gap-2 text-[12px] text-text-muted" }, [el("span", { class: "w-1.5 h-1.5 rounded-full bg-accent-cyan" }), `${moduleName} · ${facts.length.toLocaleString()} recovered`]));
  const brief = subArtifactBrief(subArtifact);
  if (brief) container.appendChild(brief);

  const rows = facts.map((f) => f.Fields ?? {}).filter((f) => f.relative_path);
  if (rows.length === 0) {
    container.appendChild(el("p", { class: "text-[13px] text-text-muted" }, "Nothing recoverable was kept in this group. See Carving Summary for why."));
    return;
  }

  const holder = el("div", { class: pictures ? "grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-3" : "space-y-2" });
  const more = el("button", { type: "button", class: "hover-glow mt-4 px-4 py-2 rounded-lg border border-border-rest text-[13px] text-text-secondary" });
  let shown = 0;
  const draw = () => {
    for (const f of rows.slice(shown, shown + PAGE)) holder.appendChild(pictures ? pictureCard(f) : listRow(f));
    shown = Math.min(rows.length, shown + PAGE);
    more.textContent = `Show more (${(rows.length - shown).toLocaleString()} remaining)`;
    more.classList.toggle("hidden", shown >= rows.length);
  };
  more.addEventListener("click", draw);
  container.appendChild(holder);
  container.appendChild(more);
  draw();
}
