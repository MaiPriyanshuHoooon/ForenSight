// Sidebar grouping by investigator question, derived from the archetype map (sub-artifact -> archetype) rather than any module-id table.
import MAP from "../archetype-map.json";

export const GROUPS = [
  { id: "activity", name: "User activity", icon: "user", arch: ["calendar", "event-timeline", "console", "lifespan"] },
  { id: "files", name: "Files and content", icon: "folder", arch: ["file-explorer", "content", "hits-in-context"] },
  { id: "comms", name: "Web and communications", icon: "globe", arch: ["conversation", "people", "web-journey", "connection-graph"] },
  { id: "persist", name: "Execution and persistence", icon: "repeat", arch: ["execution-ledger", "process-tree", "persistence-board", "evidence-chain"] },
  { id: "system", name: "Device and system", icon: "cpu", arch: ["spec-sheet", "app-shelf", "permission-matrix"] },
];
const byArch = new Map(GROUPS.flatMap((g) => g.arch.map((a) => [a, g.id])));

export const archetypeOf = (sub) => MAP.map[sub]?.archetype ?? null;
/** Group id for a sub-artifact; anything the map does not know sits with the device and system group. */
export const groupOf = (sub) => byArch.get(archetypeOf(sub)) ?? "system";
export const TIER_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
export const worstTier = (b) => (b.critical ? "critical" : b.high ? "high" : b.medium ? "medium" : null);
