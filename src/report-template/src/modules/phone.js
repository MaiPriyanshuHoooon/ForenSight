// Phone triage views (Gateways #26/#27, docs/mobile/mockup-report-communications.png):
// the device card that stands in for the machine header, the Device summary that stands in for the
// Machine Summary, and the Communications view — conversation threads as chat bubbles beside a call
// log. Every value comes from facts in the shared vocabulary (docs/schema/common-fields.md), so the
// same code reads an Android and an iPhone report.

const PHONE_KINDS = new Set(["AndroidPhone", "iPhone"]);

/** True when the report describes a phone rather than a computer (ScanMetadata.EvidenceSource). */
export function isPhoneReport(meta) {
  return PHONE_KINDS.has(meta?.EvidenceSource?.Kind);
}



/** Reads the indicator analyzer's footprint lines into one verdict: what was checked and whether anything matched. */
export function indicatorCheck(footprintEntries, facts) {
  const lines = (footprintEntries ?? []).map((e) => e.Detail ?? "").filter((d) => d.startsWith("Phone indicators"));
  const summary = lines.find((d) => /^Phone indicators: (No |\d|[\d,]+ known)/.test(d));
  if (!summary) return null;
  const num = (s) => Number(String(s).replace(/,/g, ""));
  const m = summary.match(/\(([\d,]+) indicators from (\d+) files checked against ([\d,]+) (?:facts|artifacts)\)/);
  const hits = facts.filter((f) => f.SubArtifact === "Phone Indicator Match");
  const files = lines.map((d) => d.match(/^Phone indicators: '([^']+)' - (.*?); \d+ malformed/)).filter(Boolean)
    .map(([, name, types]) => ({ name, total: [...types.matchAll(/=(\d+)/g)].reduce((n, x) => n + num(x[1]), 0) }));
  const state = /No indicator files supplied|0 usable indicators/.test(summary) ? "not-run" : hits.length > 0 || /known-indicator match/.test(summary) ? "hit" : "clean";
  return { state, summary, hits, files, indicators: m ? num(m[1]) : 0, fileCount: m ? num(m[2]) : 0, factsChecked: m ? num(m[3]) : 0 };
}


