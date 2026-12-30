import { leaf, ABSENT } from "./correlation-ui.js";
import { timeOrder } from "./correlation-flow.js";
import { fmtInstant } from "./dom.js";
import { parseFinding } from "./correlation.js";
import { groupActs, listMechs, whenPhrase, canonAccount, actSentence } from "./correlation-acts.js";
import { traceKeys, topicGroups, stemTokens } from "./correlation-topic.js";

// Display words for Correlated Findings, derived from stable keys (rule id, step fields, the cited artifact's fields); never from the engine's prose title.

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
  if (PATHISH.test(t) || t.startsWith('"') || !/\s/.test(t) || /^[^\s\\/]+(\\[^\\]+)+$/.test(t)) return leaf(t);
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
/** A step's name; an engine step that says "flagged" becomes the match kind of the artifact it cites (Hash, Keyword, YARA, Pattern or Indicator Match). */
const DISK = { "File seen (file-system record)": "Seen on disk", "File removed (file-system record)": "Removed from disk" };
export const stepName = (s) => (DISK[s.step] ? DISK[s.step] : FLAGGED.test(s.step) ? STEP_NAME[s.step] ?? `${kindOfSub(s.sub_artifact) ?? "Indicator"} Match${/command/i.test(s.step) ? " on Command" : ""}` : s.step);
/** The step that names the matched file, with its match kind; null for a rule that is not a match rule. */
export function matchStep(f) {
  if (!MATCH_TAIL[f.rule]) return null;
  const s = f.steps.find((x) => kindOfSub(x.sub_artifact));
  return s ? { step: s, kind: kindOfSub(s.sub_artifact) } : null;
}
/** "Matched keyword 'Encrypted Container' on list financial-crime-terms", from the cited artifact's own fields. */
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

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const times = (n) => (n === 1 ? "once" : `${n} times`);
const ranN = (c) => c.acts.filter((a) => /\bran\b/i.test(a.name) && !/during the session/i.test(a.name)).reduce((n, a) => n + a.n, 0);
const ranF = (c) => (ranN(c) ? [{ k: "ran", n: ranN(c) }] : []);
const startF = (c) => (c.has(/set to start|service installed|task points/i) ? [{ k: "start", t: "was set to start automatically" }] : []);
const arrF = (c) => (c.has(/arrived|download/i) ? [{ k: "arr", t: "was created on the system" }] : []);
const matchF = (tail, k) => (c) => [c.i === 0 || !c.matched ? { k: "match", t: `matched ${c.m}` } : null, { k, t: tail }].filter(Boolean);

/**
 * Rule id -> { meaning, subject?(c), frags(c) }. frags are short clauses that follow the subject; k dedupes them across merged findings.
 * c: obj (this finding's own object), subj (the card's object), acts, m (the match in words), acct (remote session account), n(re) / has(re) / mech(re) over the act names.
 * Plain, short, neutral wording: what happened, never what the person intended.
 */
export const RULE_INFO = {
  "COR-CHAIN-01": { meaning: (c) => (c.has(/set to start/i) ? "Persistence" : "Program Activity"), frags: (c) => [...arrF(c), ...startF(c), ...ranF(c)] },
  "COR-SVCUSER-01": { meaning: "Persistence", frags: (c) => [{ k: "start", t: c.obj !== c.subj ? `was installed as the service '${c.obj}', which starts from a user folder` : "was installed as a service that starts from a user folder" }, ...ranF(c)] },
  "COR-TASKUSER-01": { meaning: "Persistence", frags: (c) => [{ k: "start", t: "is started by a scheduled task that points to a user folder" }, ...ranF(c)] },
  "COR-ROOTCRON-01": { meaning: "Persistence With Root Access", frags: () => [{ k: "root", t: "is in a startup entry in a temporary folder of an account that gained root access" }] },
  "COR-DROPPER-01": { meaning: "Downloaded Program Ran", frags: (c) => [{ k: "arr", t: "was downloaded" }, ...ranF(c)] },
  "COR-DLRUN-01": { meaning: "Download Command Then Program Ran", frags: (c) => [{ k: "arr", t: "was fetched by a download command" }, ...ranF(c)] },
  "COR-SHELLDLRUN-01": { meaning: "Shell Download Then Program Ran", frags: () => [{ k: "arr", t: "was fetched by a shell command" }, { k: "ran", n: 1 }] },
  "COR-GATEKEEPER-01": { meaning: "Downloaded Program Opened", frags: () => [{ k: "arr", t: "was downloaded" }, { k: "open", t: "was opened" }] },
  "COR-DOCPROG-01": { meaning: "Document Launched a Program", frags: () => [{ k: "doc", t: "was launched from a document" }] },
  "COR-RAT-01": { meaning: "Remote Access Tool Ran", frags: (c) => [{ k: "rat", t: "is a remote-access tool" }, ...ranF(c)] },
  "COR-RATSCREEN-01": { meaning: "Remote-Control App Can See the Screen", frags: (c) => [...(c.has(/installer downloaded/i) ? [{ k: "arr", t: "was downloaded" }] : []), { k: "rat", t: c.has(/control the computer/i) ? "is a remote-control app allowed to record the screen and control the computer" : "is a remote-control app allowed to record the screen" }] },
  "COR-SEARCHINST-01": { meaning: "Tool Searched For, Then Installed", frags: () => [{ k: "arr", t: "was searched for on the web and installed within a day" }] },
  "COR-APPGONE-01": { meaning: "Installed App No Longer Found", frags: () => [{ k: "arr", t: "was downloaded and installed, and is no longer found" }] },
  "COR-REMOTERUN-01": { meaning: "Remote Access Then New Program", frags: (c) => [{ k: "remote", acct: c.acct }] },
  "COR-C2ORIGIN-01": { meaning: "Connection to a Listed Address", frags: () => [{ k: "c2", t: "has a live connection to an address on an indicator list" }] },
  "COR-PWGUESS-01": { meaning: "Account Takeover Pattern", frags: (c) => [{ k: "pw", t: `had ${c.n(/failed/i) || "several"} failed sign-ins, then signed in` }] },
  "COR-EXPLICITCRED-01": { meaning: "Sign-in With Another Account's Credentials", frags: () => [{ k: "cred", t: "was used to sign in with the credentials of another account" }] },
  "COR-ACCTABUSE-01": { meaning: "New Administrator Account", frags: () => [{ k: "admin", t: "was created and added to Administrators" }] },
  "COR-ACCTREVIVE-01": { meaning: "Account Takeover Pattern", frags: () => [{ k: "revive", t: "was re-enabled and then used" }] },
  "COR-SSHKEY-01": { meaning: "SSH Key Added and Used", frags: () => [{ k: "ssh", t: "had a key added to authorized_keys that was then used to sign in" }] },
  "COR-COVER-01": { meaning: "Deleted Evidence", subject: (c) => `The ${joinWords(c.logs)} log${c.logs.length > 1 ? "s" : ""}`, frags: (c) => [{ k: "cover", t: `${c.logs.length > 1 ? "were" : "was"} cleared, and an anti-forensic program${c.prog ? ` (${c.prog})` : ""} ran` }] },
  "COR-DLDEL-01": { meaning: "Downloaded Then Deleted", frags: (c) => [{ k: "arr", t: "was downloaded" }, ...ranF(c), { k: "del", t: "was then deleted" }] },
  "COR-BROWSERWIPE-01": { meaning: "Deleted Evidence", frags: () => [{ k: "wipe", t: "is missing from the browser history, but a deleted record of it was recovered" }] },
  "COR-VSSDEL-01": { meaning: "Deleted Evidence", subject: () => "Restore points", frags: () => [{ k: "vss", t: "were deleted" }] },
  "COR-ENCHIDE-01": { meaning: "Encrypted Container Use", frags: () => [{ k: "enc", t: "ran, and its history lists an encrypted container opened on a volume" }] },
  "COR-ANON-01": { meaning: "Anonymous Browsing Tool", frags: (c) => [{ k: "anon", t: "is an anonymity tool" }, ...ranF(c)] },
  "COR-HIDDENVM-01": { meaning: "Virtual Machine With Disk Files", frags: () => [{ k: "vm", t: "is a virtual machine with its disk files in its folder" }] },
  "COR-FLAGIN-01": { meaning: "Matched File Downloaded", frags: matchF("was downloaded", "arr") },
  "COR-FLAGOPEN-01": { meaning: "Matched File Opened", frags: matchF("was opened", "open") },
  "COR-CLOUDHIT-01": { meaning: "Matched File in Cloud Sync", frags: matchF("is in a cloud-sync folder", "cloud") },
  "COR-P2PSHARE-01": { meaning: "Matched File in File-Sharing Folder", frags: matchF("is in a folder shared by a file-sharing program", "p2p") },
  "COR-WALLET-01": { meaning: "Crypto Wallet in Use", frags: (c) => [{ k: "wallet", t: c.has(/seed phrase|extended public key/i) ? "is a crypto wallet that holds a seed phrase or extended public key" : "is a crypto wallet" }] },
  "COR-USBOUT-01": { meaning: "Same File on a USB Drive and in a User Folder", subject: () => "The same file", frags: () => [{ k: "usb", t: "is on a removable drive and in a user folder" }] },
  "COR-USBRUN-01": { meaning: "Program Ran From a USB Drive", frags: () => [{ k: "usb", t: "ran from a removable drive" }] },
  "COR-ARCHIVESTAGE-01": { meaning: "Archive Placed in Cloud Sync", frags: () => [{ k: "arch", t: "was placed in a cloud-sync folder" }] },
  "COR-SIGNALS-01": { meaning: "Several Matches on One Item", frags: () => [{ k: "sig", t: "has matches from more than one source" }] },
  "COR-PH11-01": { meaning: "Media on a Hash List Sent On", subject: () => "Media on a hash list", frags: () => [{ k: "ph", t: "was sent on" }] },
  "COR-PH1-01": { meaning: "One-Time Code Passed On", frags: () => [{ k: "ph", t: "sent a one-time code that was passed on" }] },
  "COR-PH5-01": { meaning: "Message Link Opened", frags: (c) => { const u = c.acts.flatMap((a) => a.steps).find((x) => /opened/i.test(x.step))?.item; let h = ""; try { h = new URL(u).hostname.replace(/^www\./, ""); } catch { /* not a URL */ } return [{ k: "ph", t: `sent a link${h ? ` to ${h}` : ""} that was opened in the browser` }]; } },
  "COR-PH6-01": { meaning: "Payment to Caller", frags: () => [{ k: "ph", t: "called or messaged, and was then paid by bank or UPI message" }] },
  "COR-PH2-01": { meaning: "Sideloaded App With Broad Access", frags: () => [{ k: "ph", t: "is a sideloaded app with broad access" }] },
  "COR-PH3-01": { meaning: "Remote-Control App Installed, Then Used", frags: () => [{ k: "ph", t: "is a remote-control app that was installed and then used" }] },
  "COR-PH7-01": { meaning: "Anonymity App Installed, Then Used", frags: () => [{ k: "ph", t: "is an anonymity app that was installed and then used" }] },
  "COR-PH8-01": { meaning: "Crypto Wallet App Installed, Then Used", frags: () => [{ k: "ph", t: "is a crypto wallet app that was installed and then used" }] },
  "COR-PH9-01": { meaning: "Hidden-Vault App Installed, Then Used", frags: () => [{ k: "ph", t: "is a hidden-vault app that was installed and then used" }] },
  "COR-PH17-01": { meaning: "App Used, No Install Record", frags: () => [{ k: "ph", t: "was used with no install record" }] },
  "COR-PH23-01": { meaning: "Wipe Tool Installed, Then Used", frags: () => [{ k: "ph", t: "is a wipe tool that was installed and then used" }] },
  "COR-PH31-01": { meaning: "Account Set Up With Another Person's Code", frags: () => [{ k: "ph", t: "was set up with a code from another person" }] },
  "COR-POSTURE-01": { meaning: "Hidden or Anonymous Tools", frags: () => [] },
};

const PATHLIKE = (t) => PATHISH.test(t) || /\.[a-z][a-z0-9]{1,3}$/i.test(t);
const ACCOUNT_RULES = new Set(["COR-COVER-01", "COR-ACCTABUSE-01", "COR-ACCTREVIVE-01", "COR-PWGUESS-01", "COR-EXPLICITCRED-01", "COR-SSHKEY-01"]);
/** The program, file or account a finding is about, and its full path when the items carry one. */
function objectOf(f) {
  const m = matchStep(f);
  let obj = m ? leaf(m.step.item) : f.rule === "COR-CHAIN-01" ? programOf(f) : "";
  if (!obj) for (const s of f.steps) { obj = objectName(s.item); if (obj) break; }
  if (!obj) obj = f.accounts.find((a) => a && a !== "-") ?? "";
  const paths = f.steps.map((s) => String(s.item ?? "").trim()).filter((t) => PATHISH.test(t) && objectName(t).toLowerCase() === obj.toLowerCase()).sort((a, b) => b.length - a.length);
  return { obj, path: paths[0] ?? "" };
}
/** The one object a card is about: the first path-like item or process (a service's binary counts), else the account. */
// a command line is its program: "p5tool -c pass" and ".systemd-helper 5" name p5tool and .systemd-helper (a leaf with an extension is a file name and stays whole)
const cmdProg = (o) => (/\s/.test(o) && !/\.[a-z][a-z0-9]{1,4}$/i.test(o) ? o.split(/\s+/)[0] : o);
const progOf = (f) => { for (const s of f.steps) for (const v of [s.process, s.item]) { const t = String(v ?? "").trim(), o = t && PATHLIKE(t) ? objectName(t) : ""; if (o) return o; } return ""; };
export function objectKey(f) {
  if (f.rule === "COR-POSTURE-01") return null;
  // logs cleared by the same anti-forensic program are one act
  if (f.rule === "COR-COVER-01") { const p = progOf(f); if (p) return { key: `cover|${p.toLowerCase()}`, name: p }; }
  if (!ACCOUNT_RULES.has(f.rule)) {
    const m = matchStep(f);
    for (const v of [m?.step.item, f.rule === "COR-CHAIN-01" ? programOf(f) : null, ...f.steps.flatMap((s) => [s.process, s.item])]) {
      const t = String(v ?? "").trim(), o = t && (PATHLIKE(t) || t.split(/\s+/).some((w) => PATHISH.test(w))) ? objectName(t) : "";
      if (o) return { key: cmdProg(o).toLowerCase(), name: cmdProg(o) };
    }
  }
  const o = cmdProg(objectOf(f).obj);
  return o ? { key: o.toLowerCase(), name: o } : null;
}

const MEMBER_FIELDS = (f) => ({ id: f.id, rule: f.rule, steps: f.steps, accounts: f.accounts, group: f.group });
const remoteAcct = (m) => accountsOf({ accounts: m.steps.map((s) => s.account).filter((a) => a && a !== "-").concat(m.accounts) })[0] ?? "";

/**
 * { title, summary, path, match }: summary is the one short sentence that joins every merged finding; title is "<Meaning> — <object>" for places that need a name (not shown on the row).
 * getFact(f, s) returns the cited artifact for a step or null; factOf(f, s) its fields (source words); ruleName(id) the coverage name, used only for an unmapped rule.
 */
export function describe(f, ruleName, getFact = () => null, factOf = null) {
  if (f.topic) return describeTopic(f, ruleName, getFact, factOf);
  if (f.rule === "COR-POSTURE-01") {
    const names = uniq(f.steps.map(postureShort)), head = names.slice(0, 4), list = `${head.join(", ")}${names.length > 4 ? `, +${names.length - 4}` : ""}`;
    return { title: `${RULE_INFO[f.rule].meaning}${DASH}${list}`, summary: `Tools that hide activity or data were found: ${list}.`, path: "", posture: true, same: `posture|${names.join(",").toLowerCase()}` };
  }
  const members = f.members ?? [MEMBER_FIELDS(f)], key = objectKey(members[0]), subj = key?.name ?? objectOf(members[0]).obj ?? "";
  let first = null, path = "", matched = false;
  const logs = uniq(members.filter((m) => m.rule === "COR-COVER-01").map((m) => objectOf(m).obj).filter(Boolean));
  const frags = [];
  members.forEach((m, i) => {
    const mm = matchStep(m), own = objectOf(m), acts = groupActs(m.steps, stepName, factOf && ((s) => factOf(f, s)));
    const sum = (re) => acts.filter((a) => re.test(a.name)).reduce((n, a) => n + a.n, 0);
    const F = mm ? getFact(f, mm.step)?.Fields : null, info = RULE_INFO[m.rule];
    const c = { i, matched, logs, prog: progOf(m), obj: own.obj || subj, subj, acts, acct: remoteAcct(m), m: F ? matchText(mm.kind, F).replace(/^Matched /, "") : "an indicator", n: sum, has: (re) => acts.some((a) => re.test(a.name)), mech: (re) => listMechs([...new Set(acts.filter((a) => re.test(a.name)).flatMap((a) => a.mechs))]) };
    if (i === 0) { first = { m, info, c, mm }; path = own.path; }
    if (!path && own.path.toLowerCase().endsWith(subj.toLowerCase())) path = own.path;
    for (const x of info ? info.frags(c) : [{ k: `u${i}`, t: `appears in ${plural(acts.length, "distinct act")}` }]) { if (x.k === "match") matched = true; frags.push(x); }
  });
  // one clause per kind; "ran" keeps the highest count and absorbs a remote session
  const by = new Map();
  for (const x of frags) { const at = by.get(x.k); if (!at) by.set(x.k, { ...x }); else if (x.k === "ran") at.n = Math.max(at.n, x.n); }
  const ran = by.get("ran"), rem = by.get("remote"), out = [];
  for (const x of by.values()) {
    if (x.k === "remote" && ran) continue;
    if (x.k === "ran") out.push(`${x.n > 0 ? `ran ${times(x.n)}` : "ran"}${rem ? `, including during a remote session by ${rem.acct || "a remote user"}` : ""}`);
    else if (x.k === "remote") out.push(`ran during a remote session by ${x.acct || "a remote user"}`);
    else out.push(x.t);
  }
  const list = out.length > 4 ? [...out.slice(0, 3), `${out.length - 3} other findings are linked`] : out;
  const fr = [...by.values()];
  const subject = members.every((m) => m.rule === first.m.rule) && first.info?.subject ? first.info.subject(first.c) : subj || "This item";
  const meaning = first.info ? (typeof first.info.meaning === "function" ? first.info.meaning(first.c) : first.info.meaning) : ruleTitle(f.rule, ruleName(f.rule) ?? f.shortName);
  const stages = [...new Set(f.steps.map((s) => STAGE[s.step]).filter(Boolean))];
  return { title: `${meaning}${subj ? DASH + subj : ""}`, summary: `${subject} ${joinWords(list)}.`, subject, clauses: joinWords(list), fr, path, match: first.mm, same: f.rule === "COR-CHAIN-01" ? `chain|${[...stages].sort().join(",")}|${subj.toLowerCase()}` : undefined };
}

const NUM = ["", "", "Two", "Three", "Four", "Five", "Six"];
const EXEC = /\.(exe|dll|bat|cmd|ps1|vbs|scr|com|msi|jar|sh|py|app)$/i;
const PLURAL = (t) => t.replace(/^was\b/, "were").replace(/^is\b/, "are").replace(/^has\b/, "have");
const LINK_PHRASE = { hash: () => "with the same hash", name: (l) => `named like ${l.show}`, folder: (l) => `dropped in ${l.show}`, source: (l) => `from the same download source (${l.show})`, session: () => "that ran in the same remote session" };
const LINK_ORDER = ["hash", "name", "folder", "source", "session"];

// the member's folder without the user's profile: C:\\Users\\Priyanshu\\AppData\\Local\\Temp becomes AppData\\Local\\Temp
const shortDir = (p) => { const d = String(p ?? "").replace(/[\\/][^\\/]*$/, ""); return d.replace(/^[A-Za-z]:\\Users\\(?!Public(\\|$))[^\\]+\\/i, "").replace(/^\/home\/[^/]+\//, "~/"); };
/** Terse per-member facts for a topic card's member line: its folder, then its acts in a few words. */
function memberFacts(c, d, f, factOf) {
  const acts = groupActs(c.steps, stepName, factOf && ((s) => factOf(f, s))), parts = [];
  if (d.path) parts.push(shortDir(d.path));
  const acct = d.fr?.find((x) => x.k === "remote")?.acct;
  for (const a of acts) {
    if (a.key === "start") parts.push(`set to start${a.mechs.length ? ` (${listMechs(a.mechs)})` : ""}`);
    else if (a.key === "ran") parts.push(a.n > 1 ? `ran ${a.n} times` : "ran once");
    else if (/during the (remote )?session/i.test(a.name)) parts.push(`ran in ${acct || a.steps.find((s) => s.account)?.account || "a"}${acct || a.steps.some((s) => s.account) ? "'s" : ""} remote session`);
    else if (/^remote session/i.test(a.name)) continue;
    else parts.push(actSentence(a).replace(/^./, (x) => x.toLowerCase()));
  }
  return [...new Set(parts)].slice(0, 6);
}

/** A topic card: one short line about the topic, then one line per member (lead first). */
function describeTopic(f, ruleName, getFact, factOf) {
  const cards = f.topic.cards, descs = cards.map((c) => describe(c, ruleName, getFact, factOf)), by = new Map();
  for (const d of descs) for (const x of d.fr) { const at = by.get(x.k); if (!at) by.set(x.k, { ...x }); else if (x.k === "ran") at.n += x.n; }
  const ran = by.get("ran"), rem = by.get("remote"), out = [];
  for (const x of by.values()) {
    if (x.k === "remote" && ran) continue;
    if (x.k === "ran") out.push(`ran ${x.n > 0 ? times(x.n) : ""}${rem ? `, including during a remote session by ${rem.acct || "a remote user"}` : ""}`.trim());
    else if (x.k === "remote") out.push(`ran during a remote session by ${x.acct || "a remote user"}`);
    else out.push(PLURAL(x.t));
  }
  const kinds = LINK_ORDER.filter((k) => f.topic.links.some((l) => l.kind === k)), phrase = kinds.map((k) => LINK_PHRASE[k](f.topic.links.find((l) => l.kind === k))).join(" and ");
  const names = descs.map((d) => d.subject), noun = names.every((n) => EXEC.test(n) || !/\.[a-z]{2,4}$/i.test(n)) ? "programs" : "files";
  const list = out.length > 4 ? [...out.slice(0, 3), `${out.length - 3} other findings are linked`] : out;
  const head = descs[0];
  return { ...head, title: `${head.title} and ${cards.length - 1} more`, summary: `${NUM[cards.length] ?? cards.length} ${noun} ${phrase} ${joinWords(list)}.`, members: descs.map((d, i) => ({ name: d.subject, line: `${i ? "Also: " : ""}${d.subject} — ${memberFacts(cards[i], d, f, factOf).join(" · ")}` })) };
}

/** Cards joined by a shared trace become one topic card (the most severe card leads); ctx: rowsOf(card) -> the artifacts citing it. Returns { list, alias }. */
export function mergeTopics(list, ctx) {
  const info = list.map((c) => {
    const m = c.members?.[0] ?? MEMBER_FIELDS(c), account = ACCOUNT_RULES.has(m.rule) || m.rule === "COR-POSTURE-01", o = objectOf(m), key = objectKey(m);
    return { name: account ? null : key?.name ?? (o.obj || null), path: o.path };
  });
  const groups = topicGroups(list, (c, i) => traceKeys(info[i].name, info[i].path, ctx.rowsOf(c)));
  const drop = new Set(), alias = new Map();
  for (const g of groups) {
    const cards = g.idx.map((i) => list[i]), lead = cards[0];
    const snaps = cards.map((c, i) => { c.steps.forEach((s) => { s.member = i; }); return { ...c, steps: c.steps.slice(), ids: c.ids ? [...c.ids] : [c.id] }; });
    lead.topic = { cards: snaps, links: g.links.map((l) => ({ ...l, a: g.idx.indexOf(l.a), b: g.idx.indexOf(l.b) })) };
    cards.slice(1).forEach((c) => { absorb(lead, c); alias.set(c.id, lead.id); (lead.ids ??= [lead.id]).push(...(c.ids ?? [c.id])); drop.add(c); for (const [from, to] of alias) if (to === c.id) alias.set(from, lead.id); });
  }
  return { list: list.filter((c) => !drop.has(c)), alias };
}

/** The key two findings share when they name the same object and say the same thing. */
const sameKey = (f) => { const d = describe(f, () => undefined); return `${f.group}|${d.same ?? `${d.title}|${d.summary}|${f.steps.find((x) => x.join_key === "Folder")?.item ?? ""}`}`.toLowerCase(); };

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
  for (const a0 of f.accounts) { const a = canonAccount(a0), k = a.toLowerCase(); if (!seen.has(k)) { seen.add(k); out.push(a); } }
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
  a.accounts = union(a.accounts, b.accounts, (x) => canonAccount(x).toLowerCase());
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

/** One card per file, program or account: findings on the same object merge across rules and groups into the most severe one (the list arrives severity first). */
export function mergeObject(findings) {
  const kept = new Map(), alias = new Map(), out = [];
  for (const f of findings) {
    f.members ??= [MEMBER_FIELDS(f)];
    const k = objectKey(f)?.key, at = k ? kept.get(k) : null;
    if (!k) { out.push(f); continue; }
    if (!at) { kept.set(k, f); out.push(f); continue; }
    at.members.push(...f.members); absorb(at, f); alias.set(f.id, at.id); (at.ids ??= [at.id]).push(f.id, ...(f.ids ?? []));
    for (const [from, to] of alias) if (to === f.id) alias.set(from, at.id);
  }
  return { list: out, alias };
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
  // objects first (while each finding's steps are untouched), then any leftover look-alikes
  const a = mergeIdentical(sorted, findingKey), c = mergeObject(a.list), b = mergeSame(c.list);
  c.alias.forEach((to, from) => a.alias.set(from, to)); a.alias.forEach((to, from) => a.alias.set(from, c.alias.get(to) ?? to));
  b.alias.forEach((to, from) => a.alias.set(from, to)); a.alias.forEach((to, from) => a.alias.set(from, b.alias.get(to) ?? to));
  return { list: b.list, alias: a.alias };
}
/** The findings the page lists, from the raw Correlated Finding facts. */
export const listFindings = (facts) => sortMerge(facts.map(parseFinding)).list;
