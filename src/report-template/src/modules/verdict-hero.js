// The Triage Assessment hero: gauge + five assessment-area bars, the reasons, what to do now, and what was not examined.
// Mounted only at the top of the Dashboard on computer scans. The artefact is read as transport: it is not a correlated finding.
import { parseJ, num } from "./insight-kit.js";

const WORDS = { SEIZE: "SEIZE", REVIEW: "REVIEW ON SCENE", LOW: "LOW PRIORITY", UNKNOWN: "Unrecognised assessment" };

export function parseVerdict(fact) {
  const F = fact.Fields ?? {};
  const tier = ["SEIZE", "REVIEW", "LOW"].includes(F.verdict) ? F.verdict : "UNKNOWN";
  const lenses = parseJ(F.lenses, []).map((l) => ({ ...l, score: num(l.score), raw: num(l.raw), indicators: l.indicators ?? [], state: l.state ?? "assessed" }));
  return {
    id: F.finding_id ?? "TRIAGE-VERDICT-01#1", tier, word: WORDS[tier], text: F.verdict_text ?? "", override: F.override === "critical_ioc", seizeMatch: F.override === "seize_on_match", score: num(F.score), lenses,
    reasons: parseJ(F.reasons, []), explain: F.tier_explanation ?? "", actions: parseJ(F.actions, []), handling: parseJ(F.handling_flags, {}) ?? {},
    confidence: F.confidence ?? "", confMods: String(F.confidence_modules ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    notExamined: parseJ(F.not_examined, []), caveat: F.caveat ?? "", label: F.label ?? "",
  };
}

