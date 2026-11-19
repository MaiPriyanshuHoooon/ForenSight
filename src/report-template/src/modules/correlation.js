import { reportModuleOf } from "./data.js";
import { fmtN } from "./dom.js";
import { severityTier } from "./theme.js";
import { NOT_EVALUABLE, parseRules } from "./correlation-summary.js";

// The Correlation page (gateway correlation-engine.md §4 P4, ported from demo v3): findings list, Flow and Graph tabs,
// storyline, activity calendar and heatmap, Programs, Endpoints and Coverage — one page-wide date and account filter.

export const CORRELATION_MODULE = "analyzers.correlation";
export const GROUP_NAME = { Matches: "Flagged file matches", Hiding: "Deleted or cleared items", Accounts: "Accounts", Internet: "Internet", Crypto: "Crypto", Removable: "Removable media", Execution: "Programs run", Unlinked: "Unlinked" };
const splitLines = (v) => (v ? String(v).split("\n").filter(Boolean) : []);

/** "Checks: 19 rules · 7 found · 10 no match · 2 not evaluable · 200 unlinked signals", from the Coverage fact. */
export function checksLine(coverage) {
  if (!coverage) return "Checks: no Correlation Coverage record in this report";
  const rules = parseRules(coverage);
  // each rule lands in exactly one bucket, so the three add up to the rule count
  const found = rules.filter((r) => r.found > 0).length;
  const notEval = rules.filter((r) => !(r.found > 0) && NOT_EVALUABLE.test(r.status)).length;
  const noMatch = rules.length - found - notEval;
  const n = Number(coverage.Fields?.unlinked_signals) || 0;
  return `Checks: ${rules.length} rules · ${found} found · ${noMatch} no match · ${notEval} not evaluable · ${fmtN(n)} unlinked artefact${n === 1 ? "" : "s"}`;
}

export function parseFinding(fact) {
  const F = fact.Fields ?? {};
  let steps = [];
  try { steps = JSON.parse(F.steps ?? "[]"); } catch { steps = []; }
  steps.forEach((s) => { s.module = reportModuleOf(s.module, s.sub_artifact) ?? s.module; s.ms = s.act_utc ? Date.parse(s.act_utc) : null; if (Number.isNaN(s.ms)) s.ms = null; });
  const title = F.title ?? "Untitled correlated finding";
  return {
    fact, id: F.finding_id ?? "", rule: F.rule_id ?? "", title, shortName: title.split(":")[0], group: F.triage_group ?? "",
    tier: severityTier(fact), first: F.first_act_utc, last: F.last_act_utc, accounts: (F.accounts ?? "").split(/;\s*/).filter(Boolean),
    completeness: F.completeness ?? "", evidence: splitLines(F.evidence), others: splitLines(F.other_explanations), label: F.label ?? "", ruleSource: F.rule_source ?? "", steps,
  };
}


