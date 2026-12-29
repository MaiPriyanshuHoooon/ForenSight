// Archetype registry. A view is offered only when it renders a different shape on the real rows (viable()); else the table covers it.
// Sub-artifact lists are narrowed to what earned a view on real data.
const A = (label, subs, load, viable) => ({ label, subs: new Set(subs), load, viable });
const ARCHES = [
  A("Process Tree", ["Process Snapshot", "Running Processes"], () => import("./archetypes/process-tree.js")),
  A("Connection Graph", ["Network Connections"], () => import("./archetypes/connection-graph.js")),
  A("Screen Time", ["App Usage"], () => import("./archetypes/screen-time.js")),
  A("Lifespans", ["App Usage"], () => import("./archetypes/lifespan.js")),
  A("Permission Matrix", ["Privacy Grants (TCC)", "Privacy Grant Risk"], () => import("./archetypes/permission-matrix.js")),
  A("Explorer", ["User File List", "macOS FSEvents", "Spotlight Store", "Recent Items (MRU)", "Virtual Machine Disk Files", "Trash", "File Hash", "Archive Contents", "Recent Files (XBEL)", "NTFS $UsnJrnl", "NTFS $MFT (Deleted)", "LNK Files", "ShellBags", "Recycle Bin", "ext4 Journal (Deleted)", "File Activity Timeline"], () => import("./archetypes/file-explorer.js")),
  A("Journey", ["Browsing History", "Search Terms", "Downloads", "Open Tabs / Sessions"], () => import("./archetypes/web-journey.js")),
  A("Calendar", ["Activity Day"], () => import("./archetypes/calendar.js")),
  A("In Context", ["PII Hit", "Regex Hit", "Keyword Hit", "Crypto Address Watchlist Hit"], () => import("./archetypes/hits-in-context.js")),
  A("Board", ["Persistence (On-Disk Catalog)", "Persistence (Live Snapshot)", "Persistence (systemd units)", "Persistence (cron)", "Service Installs", "Scheduled Tasks", "Run Keys"], () => import("./archetypes/persistence-board.js")),
  A("Console", ["Shell Command History", "OS Install Log", "System Log (syslog/messages)"], () => import("./archetypes/console.js")),
  A("Conversation", ["Messages", "WhatsApp Messages", "Call Log", "WhatsApp Calls", "WhatsApp Group Events"], () => import("./archetypes/conversation.js")),
  A("People", ["Contacts", "Contact Interactions", "WhatsApp Group Summary", "Accounts", "User Accounts", "Accounts (passwd/group)", "Recently Logged-On Users", "Last Login (lastlog)", "Docker Registry Credentials"], () => import("./archetypes/people.js")),
  A("Ledger", ["Prefetch", "Amcache", "Shimcache", "BAM/DAM", "UserAssist", "Process Execution", "Logged Process Starts", "Process Activity", "Binary Integrity"], () => import("./archetypes/execution-ledger.js")),
  A("Gallery", ["Photos", "Media", "Recovered Pictures", "Recovered Media", "Recovered Documents", "Recovered Databases", "Recovered Archives", "QuickLook Thumbnail Cache", "Desktop Screenshot", "Carved File Naming"], () => import("./archetypes/content.js")),
  A("Reader", ["Notes", "Document Content", "Screenshot Text", "Phone Documents"], () => import("./archetypes/content.js")),
  A("Reader", ["Files With No Findings"], () => import("./archetypes/doc-reader.js")),
  A("Timeline", ["Unified Logs", "Unified Logs (Lab)", "iPhone Unified Log Events", "Logon Events", "Application Installs and Removals", "Account Changes", "Log Tampering", "Task Events", "Device Events", "Event Record", "Activation History", "Crash Logs", "Crash History", "Shutdown Delays", "Volume Shadow Copies", "Android Log Events"], () => import("./archetypes/event-timeline.js")),
  A("App Shelf", ["Installed Applications", "Extensions", "Package History (dpkg/apt)", "Crypto Wallet Apps", "Cloud-Sync", "Dark-Web Apps", "P2P Apps", "Messaging Apps", "Encryption & Anti-Forensics", "Virtual Machine Apps", "VPN Apps", "Gaming Apps", "Known Stalkerware Package"], () => import("./archetypes/app-shelf.js")),
  A("Steps", ["Download Provenance (Quarantine)", "Executable Download", "Downloads Without Source URL"], () => import("./archetypes/evidence-chain.js")),
  A("Capture Manifest", ["RAM Capture Manifest"], () => import("./archetypes/ram-manifest.js")),
  A("Spec Sheet", [], () => import("./archetypes/spec-sheet.js")),
];
const SPEC = ARCHES[ARCHES.length - 1];

/** archetypeFor(moduleId, sub, facts) -> Promise<{ label, mod } | null>; each view module's viable(facts) decides if it earns its place. */
const APP_SUBS = new Set(["Crypto Wallet Apps", "Cloud-Sync", "Dark-Web Apps", "P2P Apps", "Messaging Apps", "Encryption & Anti-Forensics", "Virtual Machine Apps", "VPN Apps", "Gaming Apps", "Known Stalkerware Package"]);
export async function archetypeFor(moduleId, sub, facts) {
  if (moduleId === "crossplatform.ramacquisition" && sub === "RAM Capture Manifest" && facts.length) return { label: "Capture Manifest", mod: await ARCHES.find((x) => x.label === "Capture Manifest").load() }; // its own card even for one record
  if (facts.length === 1) return { label: SPEC.label, mod: await SPEC.load() }; // one rule for every sub-artifact: a single record reads as a spec sheet, never a one-row table
  if (APP_SUBS.has(sub) && facts.length >= 1 && facts.length <= 2) return { label: SPEC.label, mod: await SPEC.load() }; // 1-2 app records read best as a spec sheet
  const cands = ARCHES.filter((x) => x.subs.has(sub));
  for (const c of cands.slice(0, -1)) { const m = await c.load(); if (!m.viable || m.viable(facts)) return { label: c.label, mod: m }; } // several views for one sub-artifact: the first whose viable() holds
  let a = cands[cands.length - 1];
  if (!a && facts.length >= 1 && facts.length <= 8 && facts.every((f) => Object.keys(f.Fields ?? {}).length >= 5)) a = SPEC;
  if (!a) return null;
  const mod = await a.load();
  return !mod.viable || mod.viable(facts) ? { label: a.label, mod } : null;
}
