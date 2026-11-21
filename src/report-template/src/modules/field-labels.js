import { fmtInstant } from "./dom.js";
import { scrubModuleIds } from "../next/shell/names.js";
/**
 * Plain-language column headers and decoded cell values (CLAUDE.md §4A).
 *
 * §4A is explicit: "No raw OS field names or cryptic acronyms — never dwFileAttributes,
 * mft_record_number... Use File Path, Execution Time, User Account, File Size, Source Folder.
 * Decode hex flags, bitmasks and raw epoch timestamps into human-readable values."
 *
 * Every facts table rendered the raw snake_case key as its header, so an examiner read
 * `si_mft_changed_utc` and `is_directory`. That last one was a reported defect and not a cosmetic
 * one: a deleted DIRECTORY record showed a bare name with a `true`/`false` column nobody reads, so
 * a folder was indistinguishable from a file whose extension was missing — a real operator asked
 * what a row called `desktop` with no extension meant, and the answer was "it is a folder".
 *
 * Deliberately presentation-only. `is_directory` is emitted by six collectors across Windows, macOS
 * and Linux; renaming the FIELD would be a data-contract change rippling through all of them and
 * their tests, to fix something that is purely how a header is drawn. facts.json keeps its stable
 * machine-readable keys; only the rendering is human.
 */

/** Explicit headers where prettifying the key is not good enough. */
const FIELD_LABELS = {
  sourceModuleId: "Source Module",
  sourceSubArtifact: "Found In",
  matchKind: "Match Type",
  listName: "List Name",
  fieldName: "Field",
  matchedValue: "Matched Value",
  contextSnippet: "Context",
  offset: "Offset",
  occurrenceCount: "Occurrences",
  pages: "Pages",
  firstPage: "First Page",
  occurrences: "Each Place",
  pathCount: "Files",
  recordCount: "Records",
  records: "Found In Records",
  scoredAt: "Also At (Medium or above)",
  alsoFoundAt: "Also Found At",
  foundIn: "Found In",
  sourceHits: "Each Source",
  is_directory: "Item Type",
  imei: "IMEI",
  mdm_profiles: "Mobile Device Management (MDM) Profiles",
  jailbreak_indicators: "Jailbreak Checks",
  // §4A: raw field names never ship as headers. sha256 is the digest of the one file a row names; source_doc_sha256 is the same
  // kind of digest, stamped on every row extracted from a file, and the value that proves two paths hold identical contents.
  sha256: "SHA-256",
  source_doc_sha256: "File SHA-256",
  same_content_as: "Same Content As",
  md5: "MD5",
  file_modified_utc: "Key File Last Changed",
  fingerprint_sha256: "Key Fingerprint (SHA-256)",
  extraction_method: "Text Extraction Method",
  ocr_confidence: "OCR Confidence %",
  content_class: "Content Type",
  content_class_reason: "Classification Reason",
  entity_hits: "Personal Data Found",
  source_root: "Source Folder",
  text_content: "Document Text",
  hex_preview: "Hex Preview",
  container_path: "Found Inside",
  container_depth: "Nesting Depth",
  page_count: "Pages",
  extraction_error: "Extraction Problem",
  file_name: "File Name",
  path: "File Path",
  size_bytes: "File Size",
  allocated_bytes: "Allocated Size",
  extent_count: "Pieces",
  extents: "Piece Files",
  record_number: "Record #",
  parent_record: "Parent Record #",
  parent_record_number: "Parent Record #",
  user_account: "User Account",
  original_path: "Original Path",
  original_size_bytes: "Original Size",
  deleted_utc: "Deleted",
  resident_data: "Content In Record",
  resident_content_base64: "Recovered Content",
  content_clusters: "Content Location",
  content_state: "Content State",
  path_status: "Path Status",
  path_source: "Path Source",
  si_created_utc: "Created",
  si_modified_utc: "Modified",
  si_mft_changed_utc: "Record Changed",
  si_accessed_utc: "Accessed",
  // Unified Logs: prettify() cannot say these plainly.
  approx_size: "Approx. Size",
  followed_by_unlock_s: "Unlocked After (s)",
  logging_process: "Logging Process",
  noise_class: "Exclusion Class",
  noise_reason: "Exclusion Reason",
  change_types: "Change Types",
  record_count: "Records Merged",
  notice_count: "Notices Combined",
  group_created_utc: "Group Created",
  group_created_by: "Created By",
  current_members: "Current Members",
  current_members_count: "Current Member Count",
  admins_count: "Admin Count",
  former_members: "Former Members",
  former_members_count: "Former Member Count",
  system_counterpart: "Other Party (System Log)",
  system_counterpart_name: "Other Party Name (System Log)",
  system_direction: "Direction (System Log)",
  system_answered: "Answered (System Log)",
  // ext4 jbd2 deleted-file recovery. `full_path` and `deleted_time_utc` are the same concepts the
  // $MFT tier above already labels as "File Path" and "Deleted" under different keys — labelled
  // here too so the two deleted-file tiers read identically rather than one saying "Full Path".
  full_path: "File Path",
  deleted_time_utc: "Deleted",
  inode: "Inode Number",
  mode_octal: "Permissions (Octal)",
  links_count: "Hard Links",
  path_confidence: "Path Confidence",
  path_note: "Recovery Note",
  path_exists_now: "Path Exists Now",
  name_candidates: "Possible Names",
  modified_utc: "Modified",
  accessed_utc: "Accessed",
  changed_utc: "Record Changed",
  // Carving (Gateway #12; `format`/`offset`/`relative_path` are shared with other modules so carved-files.js labels those itself): `Recovered *` groups and `Carving Summary`.
  dimensions: "Dimensions",
  camera: "Camera (EXIF)",
  taken: "Photo Taken (EXIF)",
  contents: "Contents",
  name_inside_file: "Name Inside File",
  compressed_on: "Compressed On",
  executables_inside: "Executables Inside",
  occurrence_count: "Copies Found",
  other_offsets: "Other Offsets",
  reassembled: "Reassembled",
  fragment_offsets: "Fragments",
  hash_match: "Hash Set Match",
  original_name: "Original Name",
  name_ceiling: "Naming Caveat",
  name_not_attributed: "Name Not Attributed",
  name_applies_to: "Name Applies To",
  headers_found: "Headers Found",
  failed_validation: "Failed Validation",
  not_relevant: "Not Relevant",
  duplicates: "Duplicates",
  kept: "Kept",
  why_dropped: "Reason Dropped",
  surface_verdict: "Surface Result",
  zero_percent: "Zeroed Blocks %",
  high_entropy_percent: "High-Entropy Blocks %",
  swept_percent: "Surface Swept %",
  stride_bytes: "Probe Step (bytes)",
};

/** Per-field value decoding. A bare true/false says nothing; Folder/File says what the row IS. */
const VALUE_LABELS = {
  is_directory: { true: "Folder", false: "File" },
  resident_data: { true: "Yes, stored in the record", false: "No, stored in clusters" },
  // the keyword hit's own words for where and how it matched
  fieldName: { text_content: "Document Text" },
  matchKind: { keyword: "Keyword", hash: "Hash", regex: "Pattern", yara: "YARA", "crypto-watchlist": "Crypto Address Watchlist" },
};

/** Title-case a snake_case key, keeping short all-caps tokens (id, utc, sid) readable. */
function prettify(key) {
  return key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2") // camelCase analyzer keys read as words
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((w) => {
      if (/^(utc|id|sid|uid|gid|ip|os|pid|url|usn|mft|pe|imei|mdm|sim|iccid|mac|usb|md5|dns|ssid|uuid|gps|ocr|exif)$/i.test(w)) return w.toUpperCase();
      if (/^sha\d+$/i.test(w)) return `SHA-${w.slice(3)}`;
      return w.charAt(0).toUpperCase() + w.slice(1);
    })
    .join(" ");
}

// Engine bookkeeping that stays in the data and exports but never shows on screen (REDESIGN-PRINCIPLES rule 18).
const HIDDEN_FIELDS = new Set(["finding_refs", "rule_id", "rule_source", "finding_id"]);
/** True for a field the report never shows: finding references and correlation rule ids. */
export const isHiddenField = (key) => HIDDEN_FIELDS.has(key);

/** The column header for a field key. */
export function fieldLabelFor(key, convertedInstant = false) {
  if (!key) return "";
  // Only a column the report re-renders in the display zone drops "UTC"; the header toggle then states the zone.
  return FIELD_LABELS[key] ?? prettify((convertedInstant && key.replace(/_utc$/i, "")) || key);
}

/** The displayed value for a field, decoded where the raw form is not human-readable.
 *  Returns the value unchanged when there is no decoding for it. */
export function fieldValueFor(key, value) {
  if (value == null || value === "") return value;
  if (typeof value === "string") value = scrubModuleIds(value);
  if (JSON_LISTS[key] && String(value).startsWith("[")) return jsonList(JSON_LISTS[key], value);
  const map = VALUE_LABELS[key];
  if (!map) return value;
  return map[String(value).toLowerCase()] ?? value;
}

// The correlation engine stores its finding steps and coverage rules as JSON arrays; shown as numbered lines.
const JSON_LISTS = {
  occurrences: (x) => x.snippet != null && [x.at, x.field, x.page && "p." + x.page, x.snippet].filter(Boolean).join(" · "),
  sourceHits: (x) => x.src != null && [x.src, x.sev, x.conf, x.at, x.field, x.snippet].filter(Boolean).join(" · "),
  steps: (x) => x.step && [x.step, fmtInstant(x.act_utc), x.item, x.account].filter(Boolean).join(" · "),
  rules: (x) => x.rule_id && `${x.name ?? ""}: ${x.status ?? ""}${x.found ? ` (${x.found} found)` : ""}`,
};

function jsonList(line, value) {
  let list;
  try { list = JSON.parse(value); } catch { return value; }
  const lines = Array.isArray(list) ? list.map((x) => (x && typeof x === "object" ? line(x) : null)) : [];
  return lines.length && lines.every(Boolean) ? lines.map((t, i) => `${i + 1}. ${t}`).join("\n") : value;
}
