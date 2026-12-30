// One zipped part of the report, opened, used and dropped. Runs in the background worker, or on the page when a browser blocks workers.
import { boundaryIncludes } from "./smart-match.js";
import { factsCsv } from "./csv.js";

// raw stored strings only, exactly as Search matches them
export const blobOf = (f) => [f.ModuleId ?? "", f.SubArtifact ?? "", ...Object.entries(f.Fields ?? {}).filter(([k, v]) => v != null && !(k === "source" && /backup/i.test(v))).map(([, v]) => String(v))].join(" ").toLowerCase();
export const matchBlob = (blob, sets) => sets.every((s) => s.substring.some((t) => blob.includes(t)) || s.boundary.some((t) => boundaryIncludes(blob, t)));

/** gzip+base64 text back to the JSON text, with built-in APIs only. */
export async function unpack(raw) {
  const bytes = Uint8Array.from(atob(raw), (c) => c.charCodeAt(0));
  return new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).text();
}

// message rows are only counted per person and time, so the text is left out; a sender id keeps it, since money is read from it
const COUNT_FIELDS = ["timestamp_utc", "counterpart", "counterpart_name", "chat_name", "direction"];
const slim = (f) => {
  const F = f.Fields ?? {}, Fields = {};
  for (const k of COUNT_FIELDS) if (F[k] != null) Fields[k] = F[k];
  if (/[A-Za-z]/.test(F.counterpart ?? "")) Fields.body = F.body;
  return { ...f, Fields };
};
const CHUNK = 4000; // artifacts sent at a time, so the page never stops to receive a large list

/** op "rows": emits the artifacts in chunks. "search": the matches. "csv" / "json": a Blob. */
export async function runPart(m, emit) {
  const text = await unpack(m.raw), rows = JSON.parse(text), bytes = text.length;
  if (m.mod !== m.real) for (const f of rows) { f.CollectorModuleId = m.real; f.ModuleId = m.mod; }
  if (m.op === "rows") {
    const thin = m.count && rows[0]?.SubArtifact === "WhatsApp Messages";
    for (let i = 0; i < rows.length; i += CHUNK) { const l = rows.slice(i, i + CHUNK); emit(thin ? l.map(slim) : l); }
    return { bytes };
  }
  if (m.op === "search") {
    let n = 0; const hits = [];
    for (const f of rows) if (matchBlob(blobOf(f), m.sets)) { n++; if (hits.length < m.limit) hits.push(f); }
    return { n, hits };
  }
  const out = []; // csv / json: joined in pieces, so no single string grows past the browser's limit
  for (let i = 0; i < rows.length; i += CHUNK) { const l = rows.slice(i, i + CHUNK); out.push(m.op === "csv" ? factsCsv(l) : l.map((f) => `,\n${JSON.stringify(f)}`).join("")); }
  return { blob: new Blob(out) };
}
