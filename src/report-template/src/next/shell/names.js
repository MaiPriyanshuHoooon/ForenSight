// Display aliases for artifact-type keys: the key stays in exports and tooltips, only the shown name changes.
const ALIAS = {
  "PII Hit": "Personal Data Match",
  "Binary Integrity Heuristic": "Binary Integrity Check",
  "Phone Indicator Heuristic": "Phone Indicator Check",
  "Potential Encrypted Container (heuristic — not confirmable)": "Possible Encrypted Container",
  "Potential Encrypted Container": "Possible Encrypted Container",
  "Regex Hit": "Pattern Match",
  "Keyword Hit": "Keyword Match",
  "Crypto Address Watchlist Hit": "Watched Cryptocurrency Address",
  "Potential Encrypted Container (heuristic — not confirmable)": "Possible Encrypted Container",
  "Encrypted Container (corroborated by the container tool's own history)": "Encrypted Container (Corroborated)",
};

/** The name shown for an artifact-type key: an alias where the key is unclear or long, else the key itself. */
export const displayName = (sub) => ALIAS[sub] ?? String(sub);

/** Screen names by route key (docs/manual/23-writing-and-design-standard.md, 23.4); the router, print sections and not-built notices read it. */
export const SCREEN_NAMES = { constellation: "Evidence Map", dashboard: "Dashboard", correlation: "Correlated Findings", gallery: "Media Gallery", story: "Timeline", machine: "System Summary", activity: "User Activity", network: "Network Activity", critical: "Critical Findings", malware: "Malware Detection", keys: "Keys & Secrets", integrity: "Scan Integrity", search: "Search", device: "Device Summary", calls: "Call Logs", "call-network": "Call Network", money: "Financial Activity", modules: "Modules" };

const COVERED = /covered by '([^']+)' which was also selected/i, INCLUDED = /^\s*(?:Not run:\s*)?included in (.+?)\.?\s*$/i; // old and new wording
const coveredBy = (r) => (COVERED.exec(r) ?? INCLUDED.exec(r))?.[1];
/** A module that did not run only because another selected module already covers it: informational, not a fault. */
export const isSuperseded = (m) => !!m?.NotRun && !!coveredBy(m.IncompleteReason ?? "");
/** The module's end state in the standard's four words (docs/manual/23-writing-and-design-standard.md, 23.3). */
export const moduleState = (m) => (m.NotRun ? "Not run" : m.IncompleteReason ? (/cancel|operator/i.test(m.IncompleteReason) ? "Stopped by operator" : "Completed with errors") : "Completed");
/** The reason text without the machine-read "Not run: " prefix; a supersede reads "Included in <module>". */
export function reasonText(m) {
  const r = String(m?.IncompleteReason ?? "").replace(/^\s*Not run:\s*/i, "");
  const c = coveredBy(r);
  return c ? `Included in ${c}` : r.replace(/^./, (x) => x.toUpperCase());
}
/** "Not run: reason", "Not run: included in X" or "Completed with errors: reason" in one line. */
export const stateLine = (m) => (isSuperseded(m) ? `Not run: ${reasonText(m).replace(/^./, (x) => x.toLowerCase())}` : `${moduleState(m)}: ${reasonText(m)}`);

const NAMES = new Map();
// every registered module's name, so a module that ran but had no findings never falls back to its id
const DEFAULT_NAMES = { "crossplatform.osmetrics": "OS Artifacts", "crossplatform.browser": "Browser Data", "crossplatform.filecategory": "File Types", "crossplatform.encryption": "Encryption", "crossplatform.liveioc": "Live System", "crossplatform.ramacquisition": "RAM Capture", "crossplatform.contentextraction": "Document Text", "crossplatform.deletedfiles": "Deleted Files", "crossplatform.carving": "Carved Files", "windows.artifacts": "Windows Live", "windows.artifacts.lab": "Windows Lab", "windows.eventlogs": "Event Logs", "windows.eventlogs.lab": "Event Lab", "macos.artifacts": "macOS Live", "macos.artifacts.lab": "macOS Lab", "linux.artifacts": "Linux Live", "linux.artifacts.lab": "Linux Lab", "linux.containers": "Containers", "linux.containers.lab": "Containers Lab", "analyzers.keywordhash": "Keyword Hits", "analyzers.encryption": "Encryption Risk", "analyzers.liveioc": "Threat Signals", "analyzers.osartifacts": "Artifact Risk", "analyzers.carvedname": "Carved Names", "mobile.iphone": "iPhone", "mobile.android": "Android Phone" };
const EXTRA = { "mobile.ios": "iPhone", "mobile.ios.sysdiagnose": "iPhone Sysdiagnose", "mobile.android": "Android Phone", licensing: "License Check", report: "Report", "report.thumbnails": "Report Thumbnails", "analyzers.correlation": "Correlation" };
/** Fills the module display names once, from app.modules, at app start. */
export const setModuleNames = (mods) => { for (const m of mods ?? []) if (m?.Id && m.DisplayName && m.DisplayName !== m.Id) NAMES.set(m.Id, m.DisplayName); };
/** The display name for a module id, a fixed name for the non-module ids, else the id itself. */
export const moduleLabel = (id) => NAMES.get(id) ?? DEFAULT_NAMES[id] ?? EXTRA[id] ?? String(id ?? "");

const ID_TOKEN = /\b(?:crossplatform|windows|macos|linux|analyzers|mobile)\.[a-z][a-z0-9.]*[a-z0-9]/g;
const RETIRED = new Set(["analyzers.posture"]);
/** Replaces every module id inside a string with its display name; a retired module is dropped with its list separator. */
export function scrubModuleIds(text) {
  if (typeof text !== "string" || !text.includes(".")) return text;
  return text.replace(/(?:[,;]\s*)?\banalyzers\.posture\b(?:\s*[,;])?/g, (m) => (/^[,;]/.test(m) && /[,;]$/.test(m) ? ", " : "")).replace(ID_TOKEN, (id) => (RETIRED.has(id) ? "" : moduleLabel(id)));
}
