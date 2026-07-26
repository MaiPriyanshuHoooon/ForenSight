import { CREDENTIAL_KEY_PATTERN } from "./data.js";
import { slug } from "./dom.js";

/** UI.md §4 v2.3 Export dropdown — PDF (existing print pipeline), CSV and
 * JSON (facts, credential-masked — Wi-Fi/recovery passwords etc.; text_content
 * and PII export in cleartext, same as the on-screen report). All client-side
 * Blob downloads, zero network — the report never talks to anything but itself. */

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

export function exportPdf() {
  // The print pipeline IS the PDF pipeline — UI.md §7's @media print rules
  // already flatten glass/blur/glow and render every view sequentially;
  // "Save as PDF" in the browser's print dialog is how an offline, zero-
  // dependency report produces a PDF without vendoring a PDF library.
  window.print();
}

export function exportJson(payload, scanMetadata) {
  // Product policy (locked): exports mask CREDENTIAL-shaped fields only
  // (Wi-Fi/recovery passwords etc., same CREDENTIAL_KEY_PATTERN as the CSV
  // export below) — text_content and PII export in CLEARTEXT, same as the
  // on-screen report. This is otherwise the verbatim scan payload.
  const masked = {
    ...payload,
    Facts: (payload.Facts ?? []).map((fact) => {
      const fields = fact.Fields ?? {};
      const maskedFields = {};
      let anyMasked = false;
      for (const [key, value] of Object.entries(fields)) {
        if (CREDENTIAL_KEY_PATTERN.test(key) && value) {
          maskedFields[key] = "•".repeat(8);
          anyMasked = true;
        } else {
          maskedFields[key] = value;
        }
      }
      return anyMasked ? { ...fact, Fields: maskedFields } : fact;
    }),
  };
  downloadBlob(`${reportFileStem(scanMetadata)}.json`, JSON.stringify(masked, null, 2), "application/json");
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
 * sub-artifact it came from. Credential fields (password/passphrase/secret/
 * key, CREDENTIAL_KEY_PATTERN) export MASKED — text_content and PII export in
 * cleartext (product policy, locked). CSV is a data export, not the on-screen
 * report, and must not become a way to exfiltrate a raw credential value. */
export function exportCsv(facts, scanMetadata) {
  let out = csvRow(["ModuleId", "SubArtifact", "Classification", "Field", "Value"]);
  for (const fact of facts) {
    const fields = fact.Fields ?? {};
    const keys = Object.keys(fields);
    if (keys.length === 0) {
      out += csvRow([fact.ModuleId, fact.SubArtifact, fact.Classification, "", ""]);
      continue;
    }
    for (const key of keys) {
      const masked = CREDENTIAL_KEY_PATTERN.test(key) ? "•".repeat(8) : (fields[key] ?? "");
      out += csvRow([fact.ModuleId, fact.SubArtifact, fact.Classification, key, masked]);
    }
  }
  downloadBlob(`${reportFileStem(scanMetadata)}-facts.csv`, out, "text/csv");
}
