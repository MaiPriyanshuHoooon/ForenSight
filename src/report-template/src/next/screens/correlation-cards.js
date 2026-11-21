// The merged Correlated Findings cards, built once per report: the page and the Dashboard panels read the same list, summaries and id lookup.
import { ct } from "./evkit.js";
import { parseFinding, CORRELATION_MODULE } from "../../modules/correlation.js";
import { buildChain } from "../../modules/correlation-flow.js";
import { parseRules } from "../../modules/correlation-summary.js";
import { leaf } from "../../modules/correlation-ui.js";
import { describe, accountsOf, sortMerge, mergeTopics } from "../../modules/correlation-display.js";
import { canonAccount } from "../../modules/correlation-acts.js";

const built = new WeakMap();
/** { findings, byId, cited, citedOf, realFact, mechFields, mine } for a facts array; byId also resolves ids merged into another card. */
export function buildCards(facts) {
  if (built.has(facts)) return built.get(facts);
  const mine = facts.filter((f) => f.ModuleId === CORRELATION_MODULE);
  const all = mine.filter((f) => f.SubArtifact === "Correlated Finding").map(parseFinding);
  // free text out of seized data: control characters are dropped for display only
  all.forEach((f) => { f.accounts = f.accounts.map(canonAccount); f.title = ct(f.title); f.shortName = ct(f.shortName); f.evidence = f.evidence.map(ct); f.others = f.others.map(ct); f.steps.forEach((s) => { for (const k of ["step", "item", "process", "parent", "account", "join_value", "signal"]) if (s[k] != null) s[k] = ct(s[k]); s.account = canonAccount(s.account); }); });
  const cited = new Map();
  for (const f of facts) { const refs = f.Fields?.finding_refs; if (!refs) continue; for (const r of String(refs).split(",")) { if (!cited.has(r)) cited.set(r, []); cited.get(r).push(f); } }
  const citedOf = (f) => (f.ids ?? [f.id]).flatMap((id) => cited.get(id) ?? []);
  const merged = sortMerge(all), topics = mergeTopics(merged.list, { rowsOf: citedOf }), findings = topics.list;
  merged.alias.forEach((to, from) => merged.alias.set(from, topics.alias.get(to) ?? to)); topics.alias.forEach((to, from) => merged.alias.set(from, to));
  findings.forEach((f, i) => { f.index = i; buildChain(f); });
  const byId = new Map(findings.map((f) => [f.id, f]));
  merged.alias.forEach((to, from) => byId.set(from, byId.get(to)));
  const realFact = (f, s) => {
    const rows = citedOf(f).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact);
    const best = rows.filter((c) => Object.values(c.Fields ?? {}).some((v) => v != null && s.item && String(v).includes(leaf(s.item))));
    const pick = best.length ? best : rows;
    return pick.length ? { fact: pick[0], siblings: pick.slice(0, 12) } : null;
  };
  // the cited artefact's fields for one step, matched by position among the finding's steps from the same source (null when the counts differ)
  const mechFields = (f, s) => {
    if (s.__F !== undefined) return s.__F;
    const rows = citedOf(f).filter((c) => c.ModuleId === s.module && c.SubArtifact === s.sub_artifact), same = f.steps.filter((x) => x.module === s.module && x.sub_artifact === s.sub_artifact);
    return rows.length && rows.length === same.length ? rows[same.indexOf(s)]?.Fields ?? null : null;
  };
  // each step keeps its own artefact fields, so a topic card's merged steps still name their sources
  findings.forEach((f) => (f.topic?.cards ?? [f]).forEach((c) => c.steps.forEach((s) => { if (s.__F === undefined) s.__F = mechFields(c, s); })));
  const rules = parseRules(mine.find((f) => f.SubArtifact === "Correlation Coverage") ?? null);
  const ruleName = (id) => rules.find((r) => r.rule_id === id)?.name;
  findings.forEach((f) => { f.d = describe(f, ruleName, (g, s) => realFact(g, s)?.fact ?? null, mechFields); f.who = accountsOf(f); });
  const out = { findings, byId, cited, citedOf, realFact, mechFields, mine, rules };
  built.set(facts, out);
  return out;
}
