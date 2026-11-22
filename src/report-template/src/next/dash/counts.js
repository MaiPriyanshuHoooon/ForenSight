// The Dashboard's headline counts as cards. The chain: collected = saved + excluded; in report = saved - rows held only in facts.json.
import { fmtN } from "../../modules/dom.js";
import { isPhoneReport } from "../../modules/phone.js";

/** Excluded-as-system-activity count from the report's own Scan Activity entry; null when no figure was recorded. */
export function excludedCount(footprint) {
  for (const e of footprint ?? []) { const m = e.ModuleId === "report" && /System-noise drop:\s*([\d,]+) fact/.exec(e.Detail ?? ""); if (m) return Number(m[1].replace(/,/g, "")); }
  return null;
}

/** The one "Artifacts Collected" figure: everything saved in facts.json, the same number Scan Integrity shows. */
export const collectedTotal = (app) => app.meta.FactsFileFactCount ?? app.summary.totalCollected;

/** Cards in order: Artifacts Collected, Excluded as System Activity, Artifacts in Report (only when facts.json holds more), Items Examined (laptops only), Scan Time. Each: { label, value, title? }. */
export function countCards({ meta, summary, footprint, truncations, elapsed }) {
  const noise = excludedCount(footprint), saved = meta.FactsFileFactCount ?? summary.totalCollected;
  const held = (truncations ?? []).reduce((n, t) => n + Math.max(0, (t.Total ?? 0) - (t.Carried ?? 0)), 0);
  const items = !isPhoneReport(meta) && meta.ItemsProcessed > 0 ? meta.ItemsProcessed : null;
  return [
    { label: "Artifacts Collected", value: fmtN(saved), title: "Every artifact saved in facts.json" },
    noise ? { label: "Excluded as System Activity", value: fmtN(noise), title: "Removed from facts.json and this report" } : null,
    held ? { label: "Artifacts in Report", value: fmtN(Math.max(0, saved - held)), title: `${fmtN(held)} more artifacts are in facts.json only, to keep this report openable` } : null,
    items != null ? { label: "Items Examined", value: fmtN(items) } : null,
    { label: "Scan Time", value: elapsed },
  ].filter(Boolean);
}
