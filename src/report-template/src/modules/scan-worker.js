// Background worker: takes one zipped part at a time and answers with its rows, matches or export text.
import { runPart } from "./scan-core.js";

globalThis.onmessage = async ({ data }) => {
  try { const r = await runPart(data, (rows) => postMessage({ rows })); postMessage({ done: r }); }
  catch (e) { postMessage({ error: String(e?.message ?? e) }); }
};
