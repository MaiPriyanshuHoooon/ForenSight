import { TIER_LABEL, fullWhen, shortWhen, leaf, ABSENT } from "./correlation-ui.js";

// Flow tab: module → record → the chain of items the records connect, for the selected finding (ported from demo v3).

/** One stroke icon per item kind, on a 24-unit grid. */
export const ICON_PATHS = {
  website: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18Z M3 12h18 M12 3c3.2 3.6 3.2 14.4 0 18 M12 3c-3.2 3.6-3.2 14.4 0 18",
  file: "M7 3h7l5 5v13H7Z M14 3v5h5 M10 13h6 M10 17h6",
  program: "M3 5h18v14H3Z M3 9h18 M8 13l3 2-3 2",
  registry: "M8 11a4 4 0 1 0 0 8a4 4 0 1 0 0-8Z M11 12l8-8 M16 7l3 3 M14 9l2 2",
  endpoint: "M4 5h16v5H4Z M4 14h16v5H4Z M8 7.5h.01 M8 16.5h.01 M12 10v4",
  account: "M12 12a4 4 0 1 0 0-8a4 4 0 1 0 0 8Z M4 21c0-4 3.6-6 8-6s8 2 8 6",
  container: "M6 11h12v10H6Z M8 11V7a4 4 0 0 1 8 0v4 M12 15v2",
  device: "M9 2h6v6H9Z M7 8h10v8a5 5 0 0 1-10 0Z M12 21v1",
  log: "M5 3h14v18H5Z M8 8h8 M8 12h8 M8 16h5",
};
const KIND_NAME = { website: "Website", file: "File", program: "Program", registry: "Registry key", endpoint: "Network address", account: "Account", container: "Encrypted container", device: "Removable device", log: "Event log" };
const KEY_NAME = { Path: "file", Sha1: "hash", Vol: "volume", Endpoint: "address", Pid: "process", Sid: "account", Name: "name", Group: "group", Actor: "actor", Parent: "parent program", Target: "target", NameSize: "name and size", Fingerprint: "device", User: "account", Code: "code", Url: "web address", Payee: "payee", Folder: "folder", Account: "account", "Account inside session": "account" };
/** The plain link words for one join key; a Name link between two account steps is an account name. */
const keyWords = (k, s, prev) => (k === "Name" && ((s.account && String(s.join_value ?? "").replace(/^name:/, "").toLowerCase() === String(s.account).toLowerCase()) || (prev && kindOf(s) === "account" && kindOf(prev) === "account")) ? "account name" : KEY_NAME[k] ?? String(k).toLowerCase());
/** Steps in time order (undated last, rule order kept for ties); each step keeps its own node. */
export const timeOrder = (steps) => steps.map((s, i) => [s, i]).sort(([a, i], [b, j]) => (a.ms == null) - (b.ms == null) || (a.ms ?? 0) - (b.ms ?? 0) || i - j).map(([s]) => s);
export const NO_TIME = "No time recorded";

/** What kind of thing a step's item is, read from the item text and its source. */
export function kindOf(s) {
  const item = String(s.item ?? ""), sub = String(s.sub_artifact ?? "");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(item)) return "website";
  if (/^\[?[0-9a-f:.]+\]?:\d+$/i.test(item) || /^\d{1,3}(\.\d{1,3}){3}$/.test(item)) return "endpoint";
  if (/^(HKLM|HKCU|HKU|HKEY_)|\\CurrentVersion\\Run/i.test(item)) return "registry";
  if (/\.(hc|tc|vc|vhdx?|dmg|sparsebundle)$/i.test(item)) return "container";
  if (/usb|removable|device/i.test(sub)) return "device";
  if (/\.(exe|dll|bat|cmd|ps1|vbs|scr|com|msi|jar|sh|py|app)\b/i.test(item)) return "program";
  if (/log clear|cleared/i.test(`${s.step} ${sub}`)) return "log";
  if (!/[\\/]/.test(item) && (/^(Sid|Name|Account)$/.test(s.join_key ?? "") || /account|logon|sign/i.test(sub))) return "account";
  return "file";
}

const nodeId = (s) => (s.item && s.item !== "-" && s.item !== "(item not recorded)" ? s.item : s.join_value || s.step);

/** The shared value a link names, in the words a person would use: the file, the account, the process. */
function linkValue(s) {
  const k = String(s.join_key ?? "").split("+")[0], v = s.join_value;
  if (/^(Sid|User|Account|Name|Account inside session)$/.test(k)) return ABSENT(v) || /^S-1-/.test(v) ? s.account : String(v).replace(/^name:/, "").split("|").slice(0, 2).join(" / ");
  if (/^(Path|Folder)$/.test(k) && !ABSENT(v)) { const l = leaf(v), it = leaf(s.item ?? ""); return it.toLowerCase() === l.toLowerCase() ? it : l; }
  return ABSENT(v) ? null : String(v);
}
/** v spelt the way the item itself spells it (the item's own case), else v. */
const spell = (v, s) => (v && new RegExp(String(v).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i").exec(String(s.item ?? ""))?.[0]) || v;
/** The link recorded on step s, in words ("same file: p5tool"); null when the step links to nothing. prev is the step before it in rule order. */
export function verbOf(s, prev) {
  const val = spell(linkValue(s), s), withVal = (w) => (val ? `${w}: ${val}` : w);
  const key = s.join_key ? String(s.join_key).split("+").map((k) => `same ${keyWords(k, s, prev)}`).join(" and ") : null;
  switch (s.link_type) {
    case "identity": case "value": return withVal(key ?? "same value");
    case "record": return key ? withVal(key) : s.process ? `same program: ${spell(leaf(s.process), s)}` : "same artefact";
    case "sidebyside": return `${withVal("same account")}, close in time`;
    default: return null;
  }
}

/** A link's value spelt as the finding's own items spell it ("same program: svchost-update.exe"). */
export const ownCase = (f, verb) => (verb ? verb.replace(/: ([^,]+)/, (m, v) => { const n = new Map(); for (const s of f.steps) { const l = leaf(s.item ?? ""); if (l.toLowerCase() === v.toLowerCase()) n.set(l, (n.get(l) ?? 0) + 1); } return `: ${[...n].sort((a, b) => b[1] - a[1])[0]?.[0] ?? v}`; }) : verb);
/** Adds `chain` (distinct items in step order) to a finding and `node` to each step. */
export function buildChain(f) {
  const idx = new Map();
  f.chain = [];
  // one program or file spelt as SVCHOST-UPDATE.EXE, a Windows path or a lower-case path is one node
  const keyOf = (id, kind) => (kind === "file" || kind === "program" || kind === "container" ? leaf(id).toLowerCase() : id);
  const better = (a, b) => (b.length > a.length || (b.length === a.length && caps(b) < caps(a)) ? b : a);
  const caps = (t) => (t.match(/[A-Z]/g) ?? []).length;
  f.steps.forEach((s, i) => {
    const id = nodeId(s), kind = kindOf(s), key = keyOf(id, kind);
    if (!idx.has(key)) { idx.set(key, f.chain.length); f.chain.push({ id, kind, verb: ownCase(f, verbOf(s, f.steps[i - 1])) }); }
    else { const c = f.chain[idx.get(key)]; c.id = better(c.id, id); }
    s.node = idx.get(key);
    s.dashed = s.link_type === "value" || s.link_type === "sidebyside";
  });
}

/** Everything the findings say about one item, for hover details. */
export function itemRows(findings, id, moduleName = (m) => m) {
  let kind = null, first = null;
  const subs = new Set();
  findings.forEach((f) => f.steps.forEach((s) => {
    if (f.chain[s.node]?.id !== id) return;
    kind ??= f.chain[s.node].kind;
    subs.add(`${moduleName(s.module)} › ${s.sub_artifact}`);
    if (s.ms != null && (first == null || s.ms < first)) first = s.ms;
  }));
  return [["Item", id], ["Type", KIND_NAME[kind] ?? "Item"], ["First seen", first == null ? NO_TIME : shortWhen(first)], ["Source", [...subs].join("; ")]];
}

export function stepRows(f, s, quiet, moduleName = (m) => m) {
  const gone = (v) => (v == null || String(v).trim() === "-" ? null : v);
  return [
    ["When", s.act_utc ? fullWhen(s.act_utc) : NO_TIME],
    ["Severity", TIER_LABEL[f.tier]],
    ["Item", gone(s.item)],
    ["Process", gone(s.process)],
    ["Signal", gone(s.signal)],
    ["Launched by", gone(s.parent)],
    ["Account", gone(s.account)],
    ["Artefacts", s.record_count > 1 ? `${s.record_count} merged into this step` : null],
    ["Hour", quiet ? "Outside this machine's usual active hours" : null],
    ["Source", `${moduleName(s.module)} › ${s.sub_artifact}`],
    ["Link", ownCase(f, verbOf(s, f.steps[f.steps.indexOf(s) - 1])) ?? (f.steps.indexOf(s) === 0 ? "First step" : null)],
  ];
}

