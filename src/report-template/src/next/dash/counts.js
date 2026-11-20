// The Dashboard's headline counts as cards. The chain: collected = saved + excluded; in report = saved - rows held only in facts.json.
import { fmtN } from "../../modules/dom.js";

/** Excluded-as-system-activity count from the report's own Scan Activity entry; null when no figure was recorded. */
export function excludedCount(footprint) {
  for (const e of footprint ?? []) { const m = e.ModuleId === "report" && /System-noise drop:\s*([\d,]+) fact/.exec(e.Detail ?? ""); if (m) return Number(m[1].replace(/,/g, "")); }
  return null;
}

/** Cards in order: Artefacts Collected, Excluded as System Activity, Saved to facts.json, Artefacts in Report, Items Examined, Scan Time. Each: { label, value, title? }. */
export function countCards({ meta, summary, footprint, truncations, elapsed }) {
  const noise = excludedCount(footprint), saved = meta.FactsFileFactCount ?? summary.totalCollected;
  const held = (truncations ?? []).reduce((n, t) => n + Math.max(0, (t.Total ?? 0) - (t.Carried ?? 0)), 0);
  const items = typeof meta.ItemsProcessed === "number" ? meta.ItemsProcessed : null;
  return [
    { label: "Artefacts Collected", value: fmtN(saved + (noise ?? 0)) },
    noise ? { label: "Excluded as System Activity", value: fmtN(noise) } : null,
    noise || held ? { label: "Saved to facts.json", value: fmtN(saved), title: "Every artefact that was not excluded is saved in facts.json" } : null,
    { label: "Artefacts in Report", value: fmtN(Math.max(0, saved - held)), title: held ? `${fmtN(held)} artefacts are held in facts.json only, to keep this report openable` : "All saved artefacts are in this report" },
    items != null ? { label: "Items Examined", value: fmtN(items) } : null,
    { label: "Scan Time", value: elapsed },
  ].filter(Boolean);
}
