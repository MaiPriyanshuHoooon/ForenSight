import { slug } from "./dom.js";
import { NOT_EVALUABLE, parseRules } from "./correlation-summary.js";
import { ABSENT } from "./correlation-ui.js";

// The verdict shown where findings would be when there are none: what was checked, what could not be, and where to look next.
// A negative result is evidence, so it states its scope; "not checked" never reads as "clean".

const NOT_APPLICABLE = /^not applicable/i;
const COMPUTER = /^(windows|macos|linux|crossplatform)\./;
const PHONE_PAGES = ["Messages", "Call Log", "WhatsApp Messages", "WhatsApp Calls", "Installed Applications", "Browsing History", "Contacts"];
/** Derived limits: when(ctx) -> show text; edit here. ctx = { ios, phone, subs } */
export const LIMITS = [
  { when: (c) => c.ios && !c.subs.has("App Usage"), text: "App use: an iPhone backup holds no app-usage history." },
  { when: (c) => c.phone && !c.subs.has("WhatsApp Messages"), text: "WhatsApp, Telegram and other app chats: not parsed yet (only SMS/iMessage and call logs)." },
  { when: (c) => c.phone && c.subs.has("WhatsApp Messages"), text: "Telegram, Instagram and other app chats: not parsed yet (SMS/iMessage, calls and WhatsApp only)." },
];

export const isPhone = (facts) => facts.some((f) => f.ModuleId?.startsWith("mobile."));
/** A phone scan with no computer-module facts: Programs and network endpoints have nothing to show. */
export const isPhoneOnly = (facts) => isPhone(facts) && !facts.some((f) => COMPUTER.test(f.ModuleId ?? ""));

/** Pure summary of the coverage record: state "clean" | "not-assessed", rule buckets, and the sub-line parts. */
export function buildVerdict(coverage, facts, activityFacts) {
  const rules = parseRules(coverage);
  const phoneOnly = isPhoneOnly(facts);
  const outside = (r) => phoneOnly && !/^COR-PH/.test(r.rule_id ?? "");   // on a phone-only scan only the phone rules can make a result clean
  const na = rules.filter((r) => !(r.found > 0) && (NOT_APPLICABLE.test(r.status) || (outside(r) && !NOT_EVALUABLE.test(r.status))));
  const notEval = rules.filter((r) => !(r.found > 0) && !na.includes(r) && NOT_EVALUABLE.test(r.status));
  const evaluated = rules.filter((r) => !na.includes(r) && !notEval.includes(r));
  const F = coverage?.Fields ?? {};
  const days = activityFacts.map((f) => f.Fields?.day_utc).filter(Boolean).sort();
  const span = !ABSENT(F.checked_span) ? String(F.checked_span) : days.length ? `${days[0]} → ${days.at(-1)}` : null;
  const subs = new Set(facts.map((f) => f.SubArtifact));
  const ctx = { ios: facts.some((f) => (f.CollectorModuleId ?? f.ModuleId) === "mobile.ios"), phone: isPhone(facts), subs };
  const pages = [];
  for (const f of facts) {
    const key = `${f.ModuleId}|${f.SubArtifact}`;
    if (f.ModuleId?.startsWith("mobile.") && PHONE_PAGES.includes(f.SubArtifact) && !pages.some((p) => p.key === key)) pages.push({ key, label: f.SubArtifact, href: `#sub-${slug(f.ModuleId)}-${slug(f.SubArtifact)}` });
  }
  return {
    state: evaluated.length ? "clean" : "not-assessed", phone: phoneOnly, evaluated, notEval, na, span, hasDays: days.length > 0, pages,
    acts: ABSENT(F.dated_acts_counted) ? null : Number(F.dated_acts_counted), sources: ABSENT(F.checked_sources) ? null : String(F.checked_sources),
    limits: LIMITS.filter((l) => l.when(ctx)).map((l) => l.text), unlinked: Number(F.unlinked_signals) || 0, hasCoverage: !!coverage,
  };
}


