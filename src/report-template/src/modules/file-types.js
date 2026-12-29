// File-type groups shared by every table and the Explorer; the scanner counts files with the same list.
import TYPES from "./file-types.json";

export const OTHER = "Other";
export const TYPE_NAMES = [...Object.keys(TYPES), OTHER];
const BY_EXT = new Map(Object.entries(TYPES).flatMap(([t, xs]) => xs.map((x) => [x, t])));
const PATH_KEYS = ["file_name", "original_path", "target_path", "reconstructed_path", "file_path", "deleted_name", "filename", "path"];
const NOT_FILES = /^(Cookies|User File Counts|Collection Blocked)/;

/** The group a file name or path belongs to, from its extension. */
export const typeOf = (name) => BY_EXT.get(/\.([A-Za-z0-9]{1,10})$/.exec(String(name ?? "").trim())?.[1].toLowerCase()) ?? OTHER;

/** The file a row is about, or null when the row names none. */
export function fileOf(fact) {
  if (NOT_FILES.test(fact.SubArtifact ?? "")) return null;
  const F = fact.Fields ?? {};
  for (const k of PATH_KEYS) if (typeof F[k] === "string" && F[k]) return F[k];
  return null;
}

/** [[type, count]] largest first with Other last; empty when grouping would not split the rows. */
export function typeCounts(names) {
  const n = new Map(); let known = 0;
  for (const x of names) { if (x == null) continue; const t = typeOf(x); n.set(t, (n.get(t) ?? 0) + 1); if (t !== OTHER) known++; }
  if (n.size < 2 || known < names.length * 0.1) return [];
  return [...n].sort((a, b) => (a[0] === OTHER) - (b[0] === OTHER) || b[1] - a[1]);
}
