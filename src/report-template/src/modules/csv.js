// CSV rows for the exports: pure, so the background worker can use it too.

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
const csvRow = (cells) => cells.map(csvCell).join(",") + "\r\n";

export const CSV_HEAD = csvRow(["ModuleId", "SubArtifact", "Classification", "Field", "Value"]);

/** Long format, one line per field: artifact types have different fields, so one wide sheet would be ragged. Every value exports in cleartext, as on screen. */
export function factsCsv(facts) {
  let out = "";
  for (const fact of facts) {
    const fields = fact.Fields ?? {}, keys = Object.keys(fields);
    if (keys.length === 0) out += csvRow([fact.ModuleId, fact.SubArtifact, fact.Classification, "", ""]);
    for (const key of keys) out += csvRow([fact.ModuleId, fact.SubArtifact, fact.Classification, key, fields[key] ?? ""]);
  }
  return out;
}
