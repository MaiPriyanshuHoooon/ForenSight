import { leaf, ABSENT } from "./correlation-ui.js";
import { timeOrder } from "./correlation-flow.js";
import { fmtInstant } from "./dom.js";
import { parseFinding } from "./correlation.js";

// Display words for Correlated Findings, derived from stable keys (rule id, step fields, the cited artefact's fields); never from the engine's prose title.

export const GROUP_TITLE = { Execution: "Programs and Persistence", Internet: "Internet and Downloads", Accounts: "Accounts and Sign-ins", Hiding: "Anti-Forensics and Concealment", Matches: "Hash and Keyword Matches", Removable: "Removable Media and Cloud", Crypto: "Crypto Wallets and Addresses" };
export const groupTitle = (g) => GROUP_TITLE[g] ?? g;

const SMALL = new Set(["a", "an", "and", "as", "at", "by", "for", "from", "in", "of", "on", "or", "the", "to", "with", "then", "after"]);
/** Title Case for a rule name: small words stay lower, hyphenated parts each take a capital. */
export const titleCase = (s) => String(s ?? "").trim().replace(/[^\s]+/g, (w, i) => (i > 0 && SMALL.has(w.toLowerCase()) ? w.toLowerCase() : w.replace(/(^|-)([a-z])/g, (_, a, b) => a + b.toUpperCase())));

const DASH = " — ";
const PATHISH = /^(\/|[A-Za-z]:\\|~)/;
/** What a person would call the object: a file leaf, or the program inside a command line. */
export function objectName(item) {
  const t = String(item ?? "").trim();
  if (!t || t === "-" || ABSENT(t)) return "";
  if (PATHISH.test(t) || t.startsWith('"') || !/\s/.test(t)) return leaf(t);
  const tok = t.split(/\s+/).find((w) => PATHISH.test(w));
  return tok ? leaf(tok) : t;
}

const KIND_OF_SUB = [[/keyword/i, "Keyword"], [/hash/i, "Hash"], [/yara/i, "YARA"], [/regex|pattern/i, "Pattern"]];
const MATCH_TAIL = { "COR-FLAGIN-01": "in Downloaded File", "COR-FLAGOPEN-01": "in Opened File", "COR-CLOUDHIT-01": "in Cloud-Sync Folder", "COR-P2PSHARE-01": "in File-Sharing Folder" };
const kindOfSub = (sub) => KIND_OF_SUB.find(([re]) => re.test(sub ?? ""))?.[1] ?? null;
/** One display name per rule id where the engine's own rule name carries the word "flagged". */
export const RULE_NAME = { "COR-FLAGOPEN-01": "Match in Opened File", "COR-FLAGIN-01": "Match in Downloaded File", "COR-CLOUDHIT-01": "Match in Cloud-Sync Folder", "COR-P2PSHARE-01": "Match in File-Sharing Folder", "COR-C2ORIGIN-01": "Connection to an Address on an Indicator List", "COR-PH11-01": "Media on a Hash List Sent On", "COR-CHAIN-01": "Program Activity" };
export const ruleTitle = (id, name) => titleCase(RULE_NAME[id] ?? name ?? id);
const FLAGGED = /flagged/i, STEP_NAME = { "Connected to flagged address": "Connected to Address on Indicator List" };
/** A step's name; an engine step that says "flagged" becomes the match kind of the artefact it cites (Hash, Keyword, YARA, Pattern or Indicator Match). */
export const stepName = (s) => (FLAGGED.test(s.step) ? STEP_NAME[s.step] ?? `${kindOfSub(s.sub_artifact) ?? "Indicator"} Match${/command/i.test(s.step) ? " on Command" : ""}` : s.step);
/** The step that names the matched file, with its match kind; null for a rule that is not a match rule. */
export function matchStep(f) {
  if (!MATCH_TAIL[f.rule]) return null;
  const s = f.steps.find((x) => kindOfSub(x.sub_artifact));
  return s ? { step: s, kind: kindOfSub(s.sub_artifact) } : null;
}
/** "Matched keyword 'Encrypted Container' on list financial-crime-terms", from the cited artefact's own fields. */
export function matchText(kind, F = {}) {
  const v = ABSENT(F.matchedValue) ? null : F.matchedValue, list = [F.listName, F.listOrSet].find((x) => !ABSENT(x));
  const on = list ? ` on list ${list}` : "";
  if (kind === "Hash") return `Matched hash${on}`;
  if (kind === "YARA") return `Matched YARA rule${v ? ` '${v}'` : ""}${on}`;
  return `Matched ${kind === "Pattern" ? "pattern" : "keyword"}${v ? ` '${v}'` : ""}${on}`;
}

/** "Keyword Match — 'Encrypted Container', list financial-crime-terms" for a match step. */
export function matchStepTitle(kind, F = {}) {
  const v = ABSENT(F.matchedValue) ? null : F.matchedValue, list = [F.listName, F.listOrSet].find((x) => !ABSENT(x));
  return `${kind} Match${v || list ? DASH : ""}${[v ? `'${v}'` : null, list ? `list ${list}` : null].filter(Boolean).join(", ")}`;
}

const STAGE = { "Set to start automatically": "Set to Start", Ran: "Run", Arrived: "Arrived", "Connected out": "Connected Out" };
const POSTURE_NAME = { "Dark-Web Apps": "Tor", "Encryption & Anti-Forensics": "Wiper", "P2P Apps": "Torrent client", "VPN Apps": "VPN profiles", "Crypto Wallet Files": "Crypto wallet", "Crypto Address Watchlist Hit": "Watchlisted wallet address" };
/** Moves raw ISO instants inside free text into the zone the header shows. */
export const readable = (t) => String(t ?? "").replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, (m) => fmtInstant(m));
const postureShort = (s) => {
  if (s.sub_artifact === "Dark-Web Apps") return /bridge/i.test(`${s.step} ${s.item}`) ? "Tor (bridges)" : "Tor";
  if (s.sub_artifact === "Encryption & Anti-Forensics") { const t = String(s.item ?? "").split(/[,;]/)[0].trim(); return (PATHISH.test(t) ? leaf(t) : t) || POSTURE_NAME[s.sub_artifact]; }
  return POSTURE_NAME[s.sub_artifact] ?? s.step;
};
const uniq = (xs) => { const seen = new Set(); return xs.filter((x) => { const k = x.toLowerCase(); return !seen.has(k) && seen.add(k); }); };
const postureDetail = (s) => uniq(readable(String(s.item ?? "").replace(/,?\s*(Tor last wrote|config last written)[^;]*$/i, "").replace(/\s*\(\+\d+ more\)/g, "").trim()).split(/\s*;\s*/).filter(Boolean)).join("; ");

const joinWords = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs.at(-1)}`);
/** The program a chain finding is about: the most common leaf among its path-like items. */
function programOf(f) {
  const n = new Map();
  for (const s of f.steps) for (const v of [s.item, s.process]) { const o = objectName(v); if (o && /\.[a-z0-9]{2,4}$/i.test(o)) { const k = o.toLowerCase(); const e = n.get(k) ?? { name: o, n: 0 }; e.n++; if (/[\\/]/.test(String(v))) e.name = o; n.set(k, e); } }
  return [...n.values()].sort((a, b) => b.n - a.n)[0]?.name ?? "";
}

/**
 * { title, sub, chain }: title "<Rule Name> — <object>" in Title Case; sub the second line (full path, the match, or every object); getFact(f, s) returns the cited artefact for a step or null.
 * ruleName(id) gives the coverage rule's plain name.
 */
export function describe(f, ruleName, getFact = () => null) {
  const name = ruleTitle(f.rule, ruleName(f.rule) ?? f.shortName);
  const first = f.steps[0] ?? {};
  if (f.rule === "COR-POSTURE-01") {
    const names = uniq(f.steps.map(postureShort)), head = names.slice(0, 4);
    return { title: `Anonymity and Anti-Forensic Tools${DASH}${head.join(", ")}${names.length > 4 ? `, +${names.length - 4}` : ""}`, sub: uniq(f.steps.map((s) => { const n = postureShort(s), d = postureDetail(s); return d.toLowerCase().startsWith(n.toLowerCase()) ? d : `${n}: ${d}`; })).join("; "), posture: true };
  }
  const m = matchStep(f);
  if (m) {
    const obj = leaf(m.step.item), F = getFact(f, m.step)?.Fields, dir = f.steps.find((x) => x.join_key === "Folder" && !ABSENT(x.item));
    // the folder is named: the same file in two sync folders is two findings
    return { title: `${m.kind} Match ${MATCH_TAIL[f.rule]}${DASH}${obj}`, sub: [F ? matchText(m.kind, F) : null, m.step.item !== obj ? m.step.item : null, dir ? `Folder: ${dir.item}` : null].filter(Boolean).join(" · "), match: m };
  }
  if (f.rule === "COR-CHAIN-01") {
    const stages = [...new Set(f.steps.map((s) => STAGE[s.step]).filter(Boolean))], prog = programOf(f);
    return { title: `Program ${joinWords(stages.length ? stages : ["Activity"])}${prog ? DASH + prog : ""}`, sub: "", same: `chain|${[...stages].sort().join(",")}|${prog.toLowerCase()}` };
  }
  const obj = objectName(first.item), full = String(first.item ?? "").trim();
  return { title: `${name}${obj ? DASH + obj : ""}`, sub: obj && full !== obj && PATHISH.test(full) ? full : "" };
}
/** The key two findings share when they name the same object and say the same thing. */
const sameKey = (f) => { const d = describe(f, () => undefined); return `${f.group}|${d.same ?? `${d.title}|${d.sub}`}`.toLowerCase(); };

/** "File seen x3 -> Arrived -> Ran x4 -> Set to start": consecutive repeats of one step name collapse, the whole run is shown. */
export function chainParts(f) {
  const out = [];
  for (const s of timeOrder(f.steps)) {
    const nm = stepName(s).replace(/\s*\([^)]*\)\s*$/, "").replace(/^Set to start automatically$/i, "Set to start");
    const last = out.at(-1);
    if (last && last.name === nm) last.n++; else out.push({ name: nm, n: 1 });
  }
  return out.map((p) => (p.n > 1 ? `${p.name} ×${p.n}` : p.name));
}

/** The accounts of a finding, each once (case-insensitive), in the order seen. */
export function accountsOf(f) {
  const seen = new Set(), out = [];
  for (const a of f.accounts) { const k = a.toLowerCase(); if (!seen.has(k)) { seen.add(k); out.push(a); } }
  return out;
}

/** Same rule, same steps' items, same accounts, same start: one act the engine reported twice. */
export const findingKey = (f) => [f.rule, f.steps.map((s) => s.item ?? "").join("|"), accountsOf(f).map((a) => a.toLowerCase()).sort().join(","), f.first ?? ""].join("\u0001");

/** "6 failed sign-ins" for a merged step whose name is a plural noun phrase; null otherwise. */
export const mergedTitle = (s) => (s.record_count > 1 && /s(\s+(before|after))?$/i.test(s.step) ? `${s.record_count} ${s.step.replace(/\s+(before|after)$/i, "").replace(/^./, (c) => c.toLowerCase())}` : null);

/** Merges findings that name the same rule, object, accounts and time into one; returns the kept list and an old-id -> kept-id map. */
export function mergeIdentical(findings, key) {
  const kept = new Map(), alias = new Map();
  for (const f of findings) {
    const k = key(f), at = kept.get(k);
    if (!at) { kept.set(k, f); continue; }
    alias.set(f.id, at.id); (at.ids ??= [at.id]).push(f.id);
  }
  return { list: [...kept.values()], alias };
}

const stepKey = (s) => [s.module, s.sub_artifact, s.step, String(s.item ?? "").toLowerCase(), s.act_utc, String(s.account ?? "").toLowerCase()].join("\u0001");
const union = (a, b, key = (x) => x) => { const seen = new Set(a.map(key)); return [...a, ...b.filter((x) => !seen.has(key(x)) && seen.add(key(x)))]; };
/** Folds b into a: steps combined and deduped in time order, accounts, evidence and other explanations unioned. */
function absorb(a, b) {
  a.steps = timeOrder(union(a.steps, b.steps, stepKey));
  a.accounts = union(a.accounts, b.accounts, (x) => x.toLowerCase());
  a.evidence = union(a.evidence, b.evidence); a.others = union(a.others, b.others);
  if (b.first && (!a.first || b.first < a.first)) a.first = b.first;
  if (b.last && (!a.last || b.last > a.last)) a.last = b.last;
}
/** Findings with the same displayed object and meaning in one group become one; ids stay reachable through alias and `ids`. */
export function mergeSame(findings) {
  const kept = new Map(), alias = new Map();
  for (const f of findings) {
    const k = sameKey(f), at = kept.get(k);
    if (!at) { kept.set(k, f); continue; }
    absorb(at, f); alias.set(f.id, at.id); (at.ids ??= [at.id]).push(f.id, ...(f.ids ?? []));
    for (const [from, to] of alias) if (to === f.id) alias.set(from, at.id);
  }
  return { list: [...kept.values()], alias };
}

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
/** Counts per severity for the stat cards and the group subtitle. */
export const tierCounts = (list) => { const c = { critical: 0, high: 0, medium: 0, low: 0 }; for (const f of list) c[f.tier]++; return c; };
export const worst = (list) => list.reduce((w, f) => (RANK[f.tier] > RANK[w] ? f.tier : w), "low");

// ---- rules panel ----------------------------------------------------------------------------------

const MODULE_ID = /\b(?:windows|macos|linux|crossplatform|mobile|analyzers)\.[a-z0-9.]+/g;
const SEG = { eventlogs: "Event Logs", android: "Android Phone", ios: "iPhone" };
/** A module id in a status as its display name; moduleName(id) gives the shell's name or the id back. */
const nameModule = (id, moduleName) => { const n = moduleName(id); return n !== id ? n : (SEG[id.split(".").pop()] ?? titleCase(id.split(".").pop())); };
/** The one-line reason a rule was not checked, from its status: "Android Phone did not run". */
export function notCheckedReason(status, moduleName) {
  const s = String(status ?? "").replace(/^not evaluable:?\s*/i, "");
  const first = s.split(";")[0].trim();
  if (/\b0 rows\b/.test(first)) { const p = /\(([^)]*)\)/.exec(first); return p ? p[1].replace(/^./, (c) => c.toUpperCase()) : "No rows recorded"; }
  return first.replace(MODULE_ID, (id) => nameModule(id, moduleName)).replace(/^./, (c) => c.toUpperCase()) || "Not recorded";
}

/** Rules in three sections. found: rule id -> findings on the page; a rule is Matched when it has any. */
export function ruleSections(rules, found, notEval, moduleName) {
  const own = rules.filter((r) => r.rule_id !== "TRIAGE-VERDICT-01");
  const matched = [], none = [], not = [];
  for (const r of own) {
    const fs = found.get(r.rule_id) ?? [];
    if (r.found > 0 || fs.length) matched.push({ id: r.rule_id, name: ruleTitle(r.rule_id, r.name), n: fs.length || r.found, first: fs[0] });
    // a status that starts "evaluated" ran; the marker words inside its limitation text do not make it unchecked
    else if (!/^evaluated/i.test(r.status) && notEval.test(r.status)) not.push({ id: r.rule_id, name: ruleTitle(r.rule_id, r.name), reason: notCheckedReason(r.status, moduleName) });
    else none.push({ id: r.rule_id, name: ruleTitle(r.rule_id, r.name) });
  }
  return { matched, none, not };
}

/** Most severe first, then earliest; identical reports merged. The page, the sidebar count and the tests read this one list. */
export function sortMerge(findings) {
  const sorted = findings.filter((f) => f.rule !== "COR-UNLINKED-01").sort((a, b) => RANK[b.tier] - RANK[a.tier] || String(a.first ?? "~").localeCompare(String(b.first ?? "~")) || a.id.localeCompare(b.id));
  const a = mergeIdentical(sorted, findingKey), b = mergeSame(a.list);
  b.alias.forEach((to, from) => a.alias.set(from, to)); a.alias.forEach((to, from) => a.alias.set(from, b.alias.get(to) ?? to));
  return { list: b.list, alias: a.alias };
}
/** The findings the page lists, from the raw Correlated Finding facts. */
export const listFindings = (facts) => sortMerge(facts.map(parseFinding)).list;
