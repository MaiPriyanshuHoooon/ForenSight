import { TIER_LABEL, fullWhen, shortWhen } from "./correlation-ui.js";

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
const KEY_NAME = { Path: "file", Sha1: "hash", Vol: "volume", Endpoint: "address", Pid: "process", Sid: "account", Name: "name", Group: "group", Actor: "actor", Parent: "parent program", Target: "target", NameSize: "name and size", Account: "account" };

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

function verbOf(s) {
  const key = KEY_NAME[s.join_key] ?? (s.join_key ? String(s.join_key).toLowerCase() : "value");
  switch (s.link_type) {
    case "identity": return `same ${key}`;
    case "record": return "named in record";
    case "value": return `shared ${key}`;
    case "sidebyside": return "same account, close in time";
    default: return "then";
  }
}

/** Adds `chain` (distinct items in step order) to a finding and `node` to each step. */
export function buildChain(f) {
  const idx = new Map();
  f.chain = [];
  f.steps.forEach((s) => {
    const id = nodeId(s);
    if (!idx.has(id)) { idx.set(id, f.chain.length); f.chain.push({ id, kind: kindOf(s), verb: verbOf(s) }); }
    s.node = idx.get(id);
    s.dashed = s.link_type === "value" || s.link_type === "sidebyside";
  });
}

/** Everything the findings say about one item, for hover details. */
export function itemRows(findings, id) {
  let kind = null, first = null;
  const subs = new Set(), names = new Set();
  findings.forEach((f) => f.steps.forEach((s) => {
    if (f.chain[s.node]?.id !== id) return;
    kind ??= f.chain[s.node].kind;
    subs.add(s.sub_artifact);
    names.add(f.shortName);
    if (s.ms != null && (first == null || s.ms < first)) first = s.ms;
  }));
  return [["Item", id], ["Type", KIND_NAME[kind] ?? "Item"], ["First seen", first == null ? "undated" : shortWhen(first)], ["Records", [...subs].join(", ")], ["In findings", [...names].join(", ")]];
}

export function stepRows(f, s, quiet) {
  return [
    ["When", s.act_utc ? fullWhen(s.act_utc) : "no time recorded (live or undated record)"],
    ["Severity", TIER_LABEL[f.tier]],
    ["Item", s.item],
    ["Process", s.process],
    ["Launched by", s.parent],
    ["Account", s.account],
    ["Records", s.record_count > 1 ? `${s.record_count} merged into this step` : null],
    ["Hour", quiet ? "unusual for this machine (a quiet hour)" : null],
    ["Source", `${s.module} › ${s.sub_artifact}`],
    ["Link", s.link_type ? `${verbOf(s)}${s.dashed ? " (matched on a shared value, not an identifier)" : ""}` : "first step"],
    ["Finding", f.title],
  ];
}

