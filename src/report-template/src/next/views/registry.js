// Archetype registry. A view is offered only when it renders a different shape on the real rows (viable()); else the table covers it.
// Sub-artifact lists follow design/apple-redesign/archetype-map.json, narrowed to what earned a view on real data.
const A = (label, subs, load, viable) => ({ label, subs: new Set(subs), load, viable });
const ARCHES = [
  A("Process tree", ["Process Snapshot", "Running Processes"], () => import("./archetypes/process-tree.js")),
  A("Connection graph", ["Network Connections"], () => import("./archetypes/connection-graph.js")),
  A("Lifespans", ["App Usage"], () => import("./archetypes/lifespan.js")),
  A("Permission matrix", ["Privacy Grants (TCC)"], () => import("./archetypes/permission-matrix.js")),
  A("Explorer", ["macOS FSEvents", "Spotlight Store", "Recent Items (MRU)", "Virtual Machine Disk Files", "Trash", "File Hash", "Archive Contents", "Recent Files (XBEL)", "NTFS $UsnJrnl", "NTFS $MFT (Deleted)", "LNK Files", "ShellBags", "Recycle Bin", "ext4 Journal (Deleted)", "File Activity Timeline"], () => import("./archetypes/file-explorer.js")),
  A("Journey", ["Browsing History", "Search Terms", "Downloads", "Open Tabs / Sessions"], () => import("./archetypes/web-journey.js")),
  A("Calendar", ["Activity Day"], () => import("./archetypes/calendar.js")),
  A("In context", ["PII Hit", "Regex Hit", "Keyword Hit", "Crypto Address Watchlist Hit"], () => import("./archetypes/hits-in-context.js")),
  A("Board", ["Persistence (On-Disk Catalog)", "Persistence (Live Snapshot)", "Persistence (systemd units)", "Persistence (cron)", "Service Installs", "Scheduled Tasks", "Run Keys"], () => import("./archetypes/persistence-board.js")),
  A("Console", ["Shell Command History", "OS Install Log", "System Log (syslog/messages)"], () => import("./archetypes/console.js")),
  A("Spec sheet", [], () => import("./archetypes/spec-sheet.js")),
];
const SPEC = ARCHES[ARCHES.length - 1];

/** archetypeFor(moduleId, sub, facts) -> Promise<{ label, mod } | null>; each view module's viable(facts) decides if it earns its place. */
export async function archetypeFor(moduleId, sub, facts) {
  let a = ARCHES.find((x) => x.subs.has(sub));
  if (!a && facts.length >= 1 && facts.length <= 8 && facts.every((f) => Object.keys(f.Fields ?? {}).length >= 5)) a = SPEC;
  if (!a) return null;
  const mod = await a.load();
  return !mod.viable || mod.viable(facts) ? { label: a.label, mod } : null;
}
