// The Timeline: one short plain-verb line per event, folded by day and stage, details only in the drawer.
// Built from the correlation engine's findings.
import { parseFinding } from "./correlation.js";
import { ms, base } from "./insight-kit.js";

export const STAGES = { Arrived: ["↓", 0, "files arrived"], Ran: ["▶", 1, "programs ran"], Persisted: ["↻", 2, "programs set to start automatically"], Connected: ["⇄", 3, "network connections"], Account: ["◉", 4, "account events"], Hid: ["◌", 5, "items deleted or cleared"], Opened: ["▤", 0, "flagged files opened"], Moved: ["⇢", 1, "data moves"] };
const RULE_STAGE = [["COR-DROPPER", "Arrived"], ["COR-FLAGIN", "Arrived"], ["COR-GATEKEEPER", "Arrived"], ["COR-SHELLDLRUN", "Ran"], ["COR-DOCPROG", "Ran"], ["COR-RAT", "Ran"], ["COR-FLAGOPEN", "Opened"], ["COR-CLOUDHIT", "Opened"], ["COR-WALLET", "Opened"], ["COR-DLDEL", "Hid"], ["COR-COVER", "Hid"], ["COR-VSSDEL", "Hid"], ["COR-BROWSERWIPE", "Hid"], ["COR-ANON", "Hid"], ["COR-ENCHIDE", "Hid"], ["COR-HIDDENVM", "Hid"],
  ["COR-PWGUESS", "Account"], ["COR-ACCTABUSE", "Account"], ["COR-ACCTREVIVE", "Account"], ["COR-EXPLICITCRED", "Account"], ["COR-SSHKEY", "Account"], ["COR-REMOTERUN", "Connected"], ["COR-C2ORIGIN", "Connected"],
  ["COR-SVCUSER", "Persisted"], ["COR-TASKUSER", "Persisted"], ["COR-ROOTCRON", "Persisted"], ["COR-USBOUT", "Moved"], ["COR-USBRUN", "Moved"], ["COR-ARCHIVESTAGE", "Moved"], ["COR-P2PSHARE", "Moved"]];
const GROUP_STAGE = { Hiding: "Hid", Accounts: "Account", Internet: "Connected", Removable: "Moved", Execution: "Ran", Matches: "Opened", Crypto: "Opened" };
const stageOf = (f) => RULE_STAGE.find(([p]) => f.rule.startsWith(p))?.[1] ?? GROUP_STAGE[f.group] ?? "Ran";
const nameOf = (f) => { const m = /:\s*(.+?)(?:\s\(|\s—|$)/.exec(f.title); return base(m ? m[1] : f.title) || f.title; };
const short = (t) => t.split(/\s+/).slice(0, 8).join(" ");
/** A correlated finding linked by program name only: many different names means a weak link. */
const lowConf = (f) => f.rule === "COR-CHAIN-01" && new Set(f.steps.filter((s) => s.item).map((s) => base(s.item).toUpperCase())).size > 3;

function headline(f) {
  const n = nameOf(f), r = f.rule, is = (p) => r.startsWith(p);
  if (is("COR-DROPPER")) return `Downloaded ${n}`;
  if (is("COR-FLAGIN")) return `Flagged file arrived: ${n}`;
  if (is("COR-FLAGOPEN")) return `Opened flagged file ${n}`;
  if (is("COR-DLRUN")) return `Downloaded and ran ${n}`;
  if (is("COR-DLDEL")) return `Downloaded, then deleted ${n}`;
  if (is("COR-CHAIN")) return lowConf(f) ? `${n}: linked by name only` : /→ ran$/.test(f.title) ? `${n} set to start, then ran` : `${n} ran, set to start automatically`;
  if (is("COR-COVER")) return `${n} log cleared`;
  if (is("COR-VSSDEL")) return "Restore points deleted";
  if (is("COR-BROWSERWIPE")) return "Browser history cleared";
  if (is("COR-ENCHIDE")) return `${n.replace(/\.exe$/i, "")} ran: hidden encrypted data`;
  if (is("COR-ANON")) return "Anonymous browser ran";
  if (is("COR-PWGUESS")) return `Failed sign-ins, then ${n} signed in`;
  if (is("COR-ACCTABUSE")) return `Account ${n} created, added to Administrators`;
  if (is("COR-REMOTERUN")) return "Remote session ran new programs";
  if (is("COR-C2ORIGIN")) return `Connected to listed address ${n}`;
  if (is("COR-SVCUSER")) return `Service set to start from a user folder: ${n}`;
  if (is("COR-TASKUSER")) return `Scheduled task runs ${n}`;
  if (is("COR-USBOUT")) return "Files copied to a USB drive";
  if (is("COR-USBRUN")) return `Ran ${n} from a USB drive`;
  if (is("COR-ARCHIVESTAGE")) return "Archive placed in a cloud folder";
  if (is("COR-GATEKEEPER")) return `Downloaded and opened ${n}`;
  if (is("COR-SHELLDLRUN")) return `Shell fetched and ran ${n}`;
  if (is("COR-DOCPROG")) return `Document launched ${n}`;
  if (is("COR-RAT")) return `Remote-access tool ${n} ran`;
  if (is("COR-ROOTCRON")) return `Root scheduled job runs ${n}`;
  if (is("COR-SSHKEY")) return "SSH key added or used";
  if (is("COR-WALLET")) return "Crypto wallet in use";
  if (is("COR-SIGNALS")) return `Several flagged artefacts on ${f.title.replace(/^Several signals on /, "")}`;
  return f.title;
}

export function buildStory(facts) {
  const list = facts.filter((f) => f.ModuleId === "analyzers.correlation" && f.SubArtifact === "Correlated Finding").map(parseFinding)
    .filter((f) => !f.rule.startsWith("COR-UNLINKED") && !f.rule.startsWith("COR-POSTURE"));
  list.forEach((f) => { f.t0 = ms(f.first); f.t1 = ms(f.last); f.stage = stageOf(f); f.line = short(headline(f)); f.low = lowConf(f); });
  list.sort((a, b) => (a.t0 ?? Infinity) - (b.t0 ?? Infinity));
  return list;
}
