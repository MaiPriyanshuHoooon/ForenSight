// The Triage Assessment hero: gauge + five assessment-area bars, the reasons, and what was not examined.
// Mounted only at the top of the Dashboard on computer scans. The artifact is read as transport: it is not a correlated finding.
// Display names are keyed by area key and indicator id; the payload's own names are the fallback for an unknown key.
import { parseJ, num } from "./insight-kit.js";

const WORDS = { SEIZE: "SEIZE", REVIEW: "REVIEW ON SCENE", LOW: "LOW PRIORITY", UNKNOWN: "Unrecognised assessment" };

export const AREA_NAME = { compromise: "Malware and Unauthorised Access", concealment: "Anti-Forensics", data: "File Sharing and Transfer", money: "Money and Cryptocurrency", content: "Hash and Keyword Matches" };

export const INDICATOR_HEADING = {
  "c2-established": "Live Connection to a C2 Server", "c2-attempt": "Contact With a C2 Server", "known-bad-image": "Program on a Known-Bad Hash List", yara: "File Matches a YARA Rule",
  dropper: "Downloaded Program Was Run", "acct-abuse": "Password Guessing or Account Changes", "autostart-user": "Startup Entry in a User or Temp Folder", heuristic: "Attack-Pattern Command or Altered Program",
  "log-cleared": "Event Logs Cleared", "vss-deleted": "Restore Points Deleted", "history-removed": "Browser History or Downloads Deleted", "wiper-freespace": "Disk Wiper Set to Erase Free Space", wiper: "Disk Wiper Installed",
  anon: "Tor or Anonymity Tool Used", "tor-present": "Tor Browser Installed", "enc-used": "Encrypted Container Opened", container: "Encrypted Container Recorded", "enc-tool": "Encryption Program Installed", vpn: "VPN Installed",
  "usb-out": "Same File on a USB Drive and This Computer", "usb-run": "Program Run From a USB Drive", "archive-stage": "Archive Placed in a Cloud-Sync Folder", "torrent-seeding": "Files Shared by Torrent", torrent: "Torrent Downloads", "p2p-installed": "Torrent Program Installed",
  watchlist: "Wallet Address on a Watchlist", "wallet-used": "Crypto Wallet Used", "wallet-present": "Crypto Wallet Found", "fin-number": "Card or Bank Numbers in User Files",
  "hash-match": "File Matches a Loaded Hash List", "flagged-act": "File Matching a Loaded List Downloaded, Opened or Shared", keyword: "Keyword Found in Documents or Searches", "enc-archive": "Password-Protected Archive",
};

/** The heading for an indicator id (every yara@area id reads as a YARA match); the payload's label is the fallback. */
export const indicatorHeading = (id, fallback) => INDICATOR_HEADING[id] ?? (String(id ?? "").startsWith("yara") ? INDICATOR_HEADING.yara : fallback ?? id ?? "");

export function parseVerdict(fact) {
  const F = fact.Fields ?? {};
  const tier = ["SEIZE", "REVIEW", "LOW"].includes(F.verdict) ? F.verdict : "UNKNOWN";
  const lenses = parseJ(F.lenses, []).map((l) => ({ ...l, name: AREA_NAME[l.key] ?? l.name, score: num(l.score), raw: num(l.raw), state: l.state ?? "assessed",
    indicators: (l.indicators ?? []).map((x) => ({ ...x, label: indicatorHeading(x.id, x.label) })) }));
  return {
    id: F.finding_id ?? "TRIAGE-VERDICT-01#1", tier, word: WORDS[tier], text: F.verdict_text ?? "", override: F.override === "critical_ioc", seizeMatch: F.override === "seize_on_match", score: num(F.score), lenses,
    reasons: parseJ(F.reasons, []).map((r) => ({ ...r, heading: indicatorHeading(r.reason_id, r.text) })), explain: F.tier_explanation ?? "", actions: parseJ(F.actions, []), handling: parseJ(F.handling_flags, {}) ?? {},
    confidence: F.confidence ?? "", confMods: String(F.confidence_modules ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    notExamined: parseJ(F.not_examined, []), caveat: F.caveat ?? "", label: F.label ?? "",
  };
}

const base = (p) => String(p).replace(/[\\/]+$/, "").split(/[\\/]/).pop() || String(p);
const isPath = (t) => /^[A-Za-z]:[\\/]/.test(t) || /^\/[^\s/]/.test(t) || (/[\\/]/.test(t) && !/\s{2}|[→;]/.test(t) && !/^https?:/i.test(t));
const addr = (t) => (/^0x[0-9a-f]{20,}$/i.test(t) || /^[13][A-Za-z0-9]{25,34}$/.test(t) || /^bc1[a-z0-9]{20,}$/i.test(t) ? `${t.slice(0, t.startsWith("0x") ? 6 : 5)}…${t.slice(-4)}` : t);
export const cleanTitle = (t) => String(t ?? "").replace(/\s*\(account not recorded\)\s*$/i, "").trim();
const clean = (t) => String(t).replace(/\s*\(account not recorded\)\s*$/i, "").replace(/^(.+?)\s*\(\1\)$/, "$1").trim();

/** One cited text as display items: a path becomes its file name, and the Tor, torrent, wiper and VPN texts reduce to the object they name. */
export function tidyCited(c) {
  let t = String(typeof c === "string" ? c : c?.text ?? "").trim(), sub = typeof c === "string" ? "" : c?.sub_artifact ?? "";
  if (!t) return [];
  if (sub && t === sub) return [];
  if (sub && t.startsWith(`${sub}: `)) t = t.slice(sub.length + 2);
  if (sub && t === sub) return [];
  let m = /^bridge transports:\s*(.+?)(?:,\s*Tor last wrote.*)?$/i.exec(t);
  if (m) return [`Bridges: ${m[1]}`];
  if (/share ratio/i.test(t)) return [...t.matchAll(/'([^']+)'\s+share ratio/gi)].map((x) => x[1]);
  m = /^(.+?),\s*config last written\b/i.exec(t);
  if (m) return [m[1]];
  if (/→/.test(t)) return t.split(/;\s*/).map((x) => x.split("→").pop().trim()).filter(Boolean);
  if (/^[^,]+,\s*'[^']+'/.test(t) && /'/.test(t)) return [...t.matchAll(/'([^']+)'/g)].map((x) => x[1]);
  m = /^data directory\s+(.+)$/i.exec(t);
  if (m) t = m[1];
  return t.split(/;\s*/).map((x) => (isPath(x) ? base(x) : addr(x))).filter(Boolean);
}

/** A finding's title as one detail line: the rule's lead-in (the heading already says it) and "(account not recorded)" go, paths become file names. */
export function findingDetail(title) {
  let t = String(title ?? "").trim();
  const i = t.search(/:\s/);
  if (i > 0 && !/^[A-Za-z]:[\\/]/.test(t)) t = t.slice(i + 2);
  t = clean(t);
  return t.replace(/(?:[A-Za-z]:[\\/]|\/)[^\s;,()]+/g, (p) => base(p)).trim();
}

const FLAG_ACTION = { "COR-FLAGIN-01": "Downloaded File", "COR-FLAGOPEN-01": "Opened File", "COR-CLOUDHIT-01": "File in Cloud-Sync Folder", "COR-P2PSHARE-01": "File Shared by Torrent" };
const FLAG_LIST = { "Keyword Hit": "Keyword List", "Hash Match": "Hash List", "YARA Hit": "YARA Rule", "Regex Hit": "Pattern List" };
const FLAG_WORD = { "Keyword Hit": "keyword", "Hash Match": "hash match", "YARA Hit": "YARA rule", "Regex Hit": "pattern" };
export const FLAG_SUBS = new Set(Object.keys(FLAG_LIST));

/** What flagged the file and what happened to it, read from a finding's fields (rule id and its "Flagged file" step); null for any other finding. */
export function flagKind(F) {
  const step = parseJ(F?.steps, []).find((x) => FLAG_LIST[x.sub_artifact]);
  return step ? { action: FLAG_ACTION[F.rule_id] ?? "File", list: FLAG_LIST[step.sub_artifact], sub: step.sub_artifact, path: step.item ?? "" } : null;
}
/** The file name, the kind of match, the matched value and the list, e.g. "insurance.pdf · keyword 'policy number' (list case-terms)". hit is the Keyword Hit, Hash Match, YARA Hit or Regex Hit artifact, or null. */
export function hitDetail(kind, hit) {
  const F = hit?.Fields ?? {}, mv = F.matchedValue, list = F.listName ?? F.listOrSet;
  return `${base(F.path ?? kind.path)} \u00b7 ${FLAG_WORD[kind.sub]}${mv ? ` '${mv}'` : ""}${list ? ` (list ${list})` : ""}`;
}
/** The heading for an indicator; "File matched a list" findings are named from their steps (the most common kind wins). byId: Map(finding_id -> finding fields). */
export function headingFor(id, fallback, findingIds, byId) {
  if (id === "flagged-act") {
    const n = new Map();
    for (const f of findingIds ?? []) { const k = flagKind(byId?.get(f)); if (k) n.set(`${k.action} Matches ${k.list}`, (n.get(`${k.action} Matches ${k.list}`) ?? 0) + 1); }
    if (n.size) return [...n].sort((a, b) => b[1] - a[1])[0][0];
  }
  return indicatorHeading(id, fallback);
}

/** The one detail line under a reason's heading: the first linked finding's title (a flagged file: its name, matched value and list), else the first cited object; "+N more" counts the rest. byId: Map(finding_id -> finding fields); hitOf(findingId, kind) finds the matched artifact. */
export function reasonDetail(V, r, byId, hitOf) {
  const ids = (r.finding_ids ?? []).filter((id) => byId?.has(id)), more = (r.finding_ids ?? []).length > 1 ? ` +${(r.finding_ids ?? []).length - 1} more` : "";
  if (r.reason_id === "flagged-act") { const id = ids.find((x) => flagKind(byId.get(x))); if (id) { const k = flagKind(byId.get(id)); return `${hitDetail(k, hitOf?.(id, k))}${more}`; } }
  if (ids.length) return `${findingDetail(byId.get(ids[0]).title)}${more}`;
  const ind = V.lenses.flatMap((l) => l.indicators).find((x) => x.id === r.reason_id);
  const items = [...new Map((ind?.cited ?? []).flatMap(tidyCited).map((x) => [x.toLowerCase(), x])).values()];
  if (!items.length) return "";
  if (items.length === 1) return `${items[0]}${(ind?.rows ?? 0) > 1 ? ` \u00b7 ${ind.rows} matches` : ""}`;
  return `${items[0]} +${items.length - 1} more`;
}

/** An indicator's cited artifacts grouped by module and artifact type, each value once (hex addresses compared without case). groups: [{ module, sub, items }]; subs: the artifact types the examples come from. */
export function groupCited(cited) {
  const seen = new Set(), groups = new Map(), subs = new Map();
  for (const c of cited ?? []) {
    if (typeof c === "string" || !c) continue;
    const gk = `${c.module}|${c.sub_artifact}`; subs.set(gk, { module: c.module, sub: c.sub_artifact });
    let t = String(c.text ?? "").trim();
    if (c.sub_artifact && t.startsWith(`${c.sub_artifact}: `)) t = t.slice(c.sub_artifact.length + 2).trim();
    if (!t || t === c.sub_artifact) continue;
    const key = `${gk}|${/^0x[0-9a-f]+$/i.test(t) ? t.toLowerCase() : t}`;
    if (seen.has(key)) continue; seen.add(key);
    if (!groups.has(gk)) groups.set(gk, { module: c.module, sub: c.sub_artifact, items: [] });
    groups.get(gk).items.push(t);
  }
  return { groups: [...groups.values()], subs: [...subs.values()], total: seen.size };
}

const cap1 = (s) => s.charAt(0).toUpperCase() + s.slice(1);
/** A not-examined sentence as a short label, for the card. Reads both the older and the current C# wording; display names come from `label(moduleId)`. */
export function shortGap(text, label = (x) => x) {
  const t = String(text ?? "").replace(/\s+/g, " ").trim();
  let m;
  if ((m = /^([\d,]+) content (?:hit\(s\)|hits?|match(?:es)?) outside user document folders/i.exec(t))) return `${m[1]} ${m[1] === "1" ? "match" : "matches"} outside user folders`;
  if ((m = /^([\d,]+) (?:row\(s\)|rows?|artifacts?) from (?:ForenSight's|the scan's) own run/i.exec(t))) return `${m[1]} ${m[1] === "1" ? "artifact" : "artifacts"} from the scan's own run`;
  if (/Correlation rules were switched off/i.test(t)) return "Correlation rules off";
  const mod = [[/file-category scan (failed|did not run)/i, "crossplatform.filecategory"], [/encryption scan (failed|did not run)/i, "crossplatform.encryption"], [/live indicator check (failed|did not run)/i, "analyzers.liveioc"], [/keyword,?(?: (?:PII|personal-data))? and hash analy[sz]er (failed|did not run)/i, "analyzers.keywordhash"]];
  for (const [re, id] of mod) if ((m = re.exec(t))) return `${label(id)} ${m[1] === "failed" ? "failed" : "not run"}`;
  if (/Document text was not read/i.test(t)) return `${label("crossplatform.contentextraction")} not run`;
  if (/known-bad hash (?:list|set)/i.test(t)) return "Hash list not loaded";
  if (/\bC2\)? indicator list/i.test(t)) return "C2 list not loaded";
  if (/YARA rules/i.test(t)) return "YARA rules not loaded";
  if (/crypto address watchlist/i.test(t)) return "Wallet watchlist not loaded";
  if (/keyword list/i.test(t)) return "Keyword list not loaded";
  if (/\bRAM\b.*not captured|not captured.*\bRAM\b/i.test(t)) return "RAM not captured";
  if ((m = /^(.+?): ([\d,]+ of [\d,]+ rows) shown in this report/i.exec(t))) return `${m[1]}: ${m[2]} shown`;
  if ((m = /^(.+?) did not run\b/i.exec(t))) return `${cap1(m[1])} not run`;
  const first = t.split(/[.;:(]/)[0].trim();
  return first.length <= 48 ? first : first.slice(0, 48).replace(/\s+\S*$/, "");
}

/** A lens note ("Partly assessed: no C2 indicator list was loaded; no usable YARA rules were loaded.") as short labels joined with " · ". */
export const shortNote = (note, label) => String(note ?? "").replace(/^(Not|Partly) assessed:\s*/i, "").split(/;\s*/).map((x) => shortGap(x.replace(/^no /i, "No "), label)).filter(Boolean).join(" · ");
