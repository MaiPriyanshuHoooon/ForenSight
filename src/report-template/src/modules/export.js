import { slug } from "./dom.js";

/** UI.md §4 v2.3 Export dropdown — PDF (existing print pipeline), CSV and
 * JSON (the verbatim scan payload — ForenSight shows every value it collects,
 * on screen and in exports alike; nothing is masked). All client-side Blob
 * downloads, zero network — the report never talks to anything but itself. */

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Deferred, not immediate: revoking synchronously right after click() can
  // race the browser's own download-start handling (most visible in
  // Firefox) and kill the download before it reads the blob. A macrotask
  // delay lets the click's download kick off first.
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

function reportFileStem(scanMetadata) {
  const host = scanMetadata?.HostOs ? slug(scanMetadata.HostOs) : "scan";
  const start = scanMetadata?.ScanStartUtc ? scanMetadata.ScanStartUtc.slice(0, 10) : "";
  return ["forensight", host, start].filter(Boolean).join("-");
}


export function exportJson(payload, scanMetadata) {
  // ForenSight shows every value it collects — the JSON export is the verbatim
  // scan payload, nothing masked (same as the on-screen report).
  downloadBlob(`${reportFileStem(scanMetadata)}.json`, JSON.stringify(payload, null, 2), "application/json");
}

/** Escapes one CSV field per RFC 4180, and defuses CSV/formula injection
 * (OWASP "CSV Injection"): a cell beginning with =, +, -, @, tab, or CR is a
 * live formula in Excel/Sheets when opened — and every field value here is
 * attacker-controlled forensic evidence (SSIDs, app names, raw `last`
 * output), so this is a real risk, not defense-in-depth theater. Prefixing
 * with a leading apostrophe forces spreadsheet apps to read it as text. */
function csvCell(value) {
  let s = value == null ? "" : String(value);
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",\n\r]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

function csvRow(cells) {
  return cells.map(csvCell).join(",") + "\r\n";
}

/** Facts as CSV, long format (ModuleId, SubArtifact, Classification, Field,
 * Value) rather than one wide table: sub-artifacts have different field
 * schemas (Wi-Fi passwords vs. network connections vs. installed apps), so a
 * single wide sheet would be ragged/sparse across the whole scan — long
 * format stays a clean rectangular table for every row regardless of which
 * sub-artifact it came from. Every field, credentials included, exports in
 * cleartext — the CSV is the same data the on-screen report shows. */
export function exportCsv(facts, scanMetadata) {
  let out = csvRow(["ModuleId", "SubArtifact", "Classification", "Field", "Value"]);
  for (const fact of facts) {
    const fields = fact.Fields ?? {};
    const keys = Object.keys(fields);
    if (keys.length === 0) {
      out += csvRow([fact.ModuleId, fact.SubArtifact, fact.Classification, "", ""]);
      continue;
    }
    for (const key of keys)
      out += csvRow([fact.ModuleId, fact.SubArtifact, fact.Classification, key, fields[key] ?? ""]);
  }
  downloadBlob(`${reportFileStem(scanMetadata)}-facts.csv`, out, "text/csv");
}
