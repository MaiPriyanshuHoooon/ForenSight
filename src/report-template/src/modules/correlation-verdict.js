import { el, slug } from "./dom.js";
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

const reason = (s) => String(s ?? "").replace(/^not evaluable:?\s*/i, "") || "no reason recorded";
const list = (items) => el("ul", { class: "text-[12px] text-text-secondary list-disc pl-5 space-y-0.5" }, items.map((t) => el("li", {}, t)));
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;

/** Renders the verdict card into `host`; `goActivity` scrolls to the Activity card (omitted when it has no days).
 *  Minimal on screen: a headline, one line of counts, the detail lists behind count toggles (open in print), then where to look. */
export function renderVerdict(host, v, goActivity) {
  const clean = v.state === "clean";
  const tone = clean ? "text-success-emerald" : "text-warning-amber";
  const meta = clean
    ? [`${plural(v.evaluated.length, "rule")} checked, none matched`, v.acts != null ? `${v.acts.toLocaleString()} dated acts` : null, v.span].filter(Boolean).join(" · ")
    : v.hasCoverage ? "No rule could be checked, so nothing was ruled out." : "This report has no Correlation Coverage record, so nothing was ruled out.";
  host.appendChild(el("div", { class: "flex items-start gap-3" }, [
    el("span", { class: `cor-verdict-icon ${tone}`, "aria-hidden": "true" }, clean ? "✓" : "!"),
    el("div", {}, [
      el("h2", { class: `text-[16px] font-semibold ${tone}` }, clean ? "No linked findings" : "Not assessed"),
      el("p", { class: "text-[12px] text-text-secondary mt-1" }, meta),
    ]),
  ]));

  // Each list sits behind its count (the shared cor-shut pattern: collapsed on screen, open in print).
  const toggles = el("div", { class: "flex flex-wrap gap-2 mt-3" });
  const bodies = el("div", {});
  let folds = 0;
  const fold = (label, items) => {
    if (!items.length) return;
    const body = el("div", { class: "cor-checks-body cor-shut mt-2" }, [el("p", { class: "text-[12px] font-medium text-text-primary mb-1" }, label), list(items)]);
    const btn = el("button", { type: "button", class: "filter-chip", "aria-expanded": "false", onClick: () => { const open = body.classList.toggle("cor-shut") === false; btn.setAttribute("aria-expanded", String(open)); } }, `${label} ▾`);
    toggles.appendChild(btn);
    folds++;
    bodies.appendChild(body);
  };
  fold(`${v.evaluated.length} checked`, [...v.evaluated.map((r) => `${r.name ?? r.rule_id}: ${r.checked || "found 0"}`), ...(v.sources ? [`Sources: ${v.sources}`] : [])]);
  fold(`${v.notEval.length + v.limits.length} not checked`, [...v.notEval.map((r) => `${r.name ?? r.rule_id}: ${reason(r.status)}`), ...v.limits]);
  fold(`${v.na.length} not applicable to a phone`, v.na.map((r) => r.name ?? r.rule_id));
  if (folds) { host.appendChild(toggles); host.appendChild(bodies); }

  const next = [
    goActivity ? el("button", { type: "button", class: "filter-chip", onClick: goActivity }, "Activity →") : null,
    ...v.pages.map((p) => el("a", { class: "filter-chip", href: p.href }, `${p.label} →`)),
  ].filter(Boolean);
  if (next.length) host.appendChild(el("div", { class: "flex flex-wrap gap-2 mt-3 no-print" }, next));
}
