import { slug } from "./dom.js";
import { CSV_HEAD, factsCsv } from "./csv.js";

/** UI.md §4 v2.3 Export dropdown — PDF (existing print pipeline), CSV and
 * JSON (the verbatim scan payload — ForenSight shows every value it collects,
 * on screen and in exports alike; nothing is masked). All client-side Blob
 * downloads, zero network — the report never talks to anything but itself. */

function downloadBlob(filename, pieces, mime) {
  const blob = new Blob(pieces, { type: mime });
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
  setTimeout(() => URL.revokeObjectURL(url), 60_000); // a large file is still being written long after the click
}

function reportFileStem(scanMetadata) {
  const host = scanMetadata?.HostOs ? slug(scanMetadata.HostOs) : "scan";
  const start = scanMetadata?.ScanStartUtc ? scanMetadata.ScanStartUtc.slice(0, 10) : "";
  return ["forensight", host, start].filter(Boolean).join("-");
}


const STEP = 5000, pause = () => new Promise((r) => setTimeout(r, 0));

/** The whole report as CSV or JSON: the artifacts loaded at the start, then every other part, one after another. onProgress(artifactsDone). */
export async function exportWhole(app, kind, onProgress = () => {}) {
  const start = await app.verbatimFacts(), pieces = [], csv = kind === "csv";
  pieces.push(csv ? CSV_HEAD : `{"ScanMetadata":${JSON.stringify(app.meta)},"Facts":[`);
  for (let i = 0; i < start.length; i += STEP) {
    const l = start.slice(i, i + STEP);
    pieces.push(new Blob([csv ? factsCsv(l) : l.map((f, k) => `${i + k ? ",\n" : ""}${JSON.stringify(f)}`).join("")]));
    onProgress(i + l.length); await pause();
  }
  const rest = await app.exportRest(csv ? "csv" : "json", (done) => onProgress(start.length + done));
  pieces.push(...rest.map((r) => r.blob));
  if (!csv) pieces.push(`],"FootprintEntries":${JSON.stringify(app.footprint)},"Truncations":${JSON.stringify(app.truncations)}}`);
  downloadBlob(`${reportFileStem(app.meta)}${csv ? "-facts.csv" : ".json"}`, pieces, csv ? "text/csv" : "application/json");
}
