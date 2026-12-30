// Runs work over the zipped parts of the report in up to two background workers. The zipped text stays in the page, so a part can be opened again at any time.
import ScanWorker from "./scan-worker.js?worker&inline";
import { runPart } from "./scan-core.js";

const SIZE = 2, REST = 4000; // workers at once; idle time in ms before they are closed and their memory returns
let blocked = !ScanWorker || typeof Worker === "undefined", worked = false, made = [], idle = [], queue = [], rest = 0, onPage = false;

const rawOf = (id) => { const raw = document.getElementById(id)?.textContent?.trim(); if (!raw) throw new Error(`report data '${id}' is missing`); return raw; };
const message = (t) => ({ ...t.msg, raw: rawOf(t.part.ElementId), mod: t.part.ModuleId, real: t.part.RealId });

function drop(w) { w.terminate(); made = made.filter((x) => x !== w); idle = idle.filter((x) => x !== w); }
function make() {
  const w = new ScanWorker(); made.push(w);
  w.onmessage = ({ data }) => {
    worked = true; const t = w.task;
    if (data.rows) return t.rows(data.rows);
    w.task = null; idle.push(w);
    if (data.error) t.reject(new Error(data.error)); else t.resolve(data.done);
    pump();
  };
  w.onerror = (e) => { // a browser that forbids workers fails here before any answer: the same work then runs on the page
    e.preventDefault?.(); const t = w.task; drop(w);
    if (!worked) { blocked = true; if (t) queue.unshift(t); } else t?.reject(new Error(e.message || "the background reader stopped"));
    pump();
  };
  return w;
}
async function pumpPage() {
  if (onPage) return; onPage = true;
  while (queue.length) { const t = queue.shift(); if (t.signal?.aborted) { t.reject(t.signal.reason); continue; } try { t.resolve(await runPart(message(t), t.rows)); } catch (e) { t.reject(e); } await new Promise((r) => setTimeout(r, 0)); }
  onPage = false;
}
function pump() {
  clearTimeout(rest);
  while (queue.length) {
    if (blocked) return void pumpPage();
    if (queue[0].signal?.aborted) { const t = queue.shift(); t.reject(t.signal.reason); continue; }
    let w = idle.pop();
    if (!w) { if (made.length >= SIZE) return; try { w = make(); } catch { blocked = true; continue; } }
    const t = queue.shift(); w.task = t;
    try { w.postMessage(message(t)); } catch (e) { w.task = null; idle.push(w); t.reject(e); }
  }
  if (idle.length === made.length) rest = setTimeout(() => [...made].forEach(drop), REST);
}

/** Runs msg over every part; onRows(rows) and onPart(result, artifactsDone) report as it goes. Resolves with the results in part order; rejects on the first failure or abort. */
export function scanParts(parts, msg, { onRows, onPart, signal } = {}) {
  let done = 0;
  const all = parts.map((part) => new Promise((resolve, reject) => {
    const got = [];
    queue.push({ part, msg, signal, reject, rows: (l) => { got.push(l); onRows?.(l); }, resolve: (r) => { done += part.Count; if (got.length) r.rows = got.flat(); if (!signal?.aborted) onPart?.(r, done); resolve(r); } });
  }));
  pump();
  return Promise.all(all);
}
